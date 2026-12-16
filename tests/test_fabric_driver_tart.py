"""Isolated unit tests for the Bare-Metal Apple Silicon Tart VM Fabric Driver."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import secrets
import shutil
import signal
import stat
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, Literal, NamedTuple

import pytest

from simbox.core import fs as core_fs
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
from simbox.fabric.topology import apply_topology, plan_topology
from simbox.paths import SimboxPaths


class _FakeDiskUsage(NamedTuple):
    total: int
    used: int
    free: int


_PLENTY_DISK_USAGE = _FakeDiskUsage(
    total=200 * 1024**3,
    used=50 * 1024**3,
    free=150 * 1024**3,
)


def _deterministic_try_rename_noreplace(src: Path, dst: Path) -> bool | None:
    """Deterministic no-replace directory rename fake independent of host fs/syscall support."""
    if not os.path.lexists(src):
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(src))
    if os.path.lexists(dst):
        return False
    os.rename(src, dst)
    return True


_REAL_PROBE_OS_PROCESS_IDENTITY = mac_tart_vm._probe_os_process_identity


@pytest.fixture(autouse=True)
def _isolate_tart_host_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Keep all Tart unit tests isolated from host ~/.tart, disk space, /proc/ps, and rename."""
    tart_home = tmp_path / "tart-home"
    (tart_home / "tmp").mkdir(parents=True, exist_ok=True)
    (tart_home / "vms").mkdir(parents=True, exist_ok=True)
    (tart_home / "cache").mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("TART_HOME", str(tart_home))
    monkeypatch.setattr(core_fs.shutil, "disk_usage", lambda _path: _PLENTY_DISK_USAGE)
    monkeypatch.setattr(mac_tart_vm, "try_rename_noreplace", _deterministic_try_rename_noreplace)
    monkeypatch.setattr(
        mac_tart_vm,
        "_probe_os_process_identity",
        lambda _pid, *, timeout=2.0: ("dead", None),
    )
    return tart_home


def _write_fake_tart_vm_config(
    tart_home: Path,
    vm_name: str,
    *,
    ecid: str | None = None,
    mac_address: str | None = None,
    hardware_model: str = "hwmodel-v1",
    create_disk: bool = True,
    create_nvram: bool = True,
) -> Path:
    """Create a realistic ``$TART_HOME/vms/<vm_name>`` with config, disk, and NVRAM."""
    vm_dir = tart_home / "vms" / vm_name
    vm_dir.mkdir(parents=True, exist_ok=True)
    rand_hex = secrets.token_hex(4)
    effective_mac = (
        mac_address
        if mac_address is not None
        else f"52:54:{rand_hex[0:2]}:{rand_hex[2:4]}:{rand_hex[4:6]}:{rand_hex[6:8]}"
    )
    payload = {
        "version": 1,
        "os": "Darwin",
        "arch": "arm64",
        "ecid": ecid if ecid is not None else f"ecid-{secrets.token_hex(8)}",
        "macAddress": effective_mac,
        "hardwareModel": hardware_model,
    }
    config_path = vm_dir / "config.json"
    config_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    if create_disk:
        disk_path = vm_dir / "disk.img"
        if not disk_path.exists():
            disk_path.write_bytes(b"fake-tart-disk-image")
    if create_nvram:
        nvram_path = vm_dir / "nvram.bin"
        if not nvram_path.exists():
            nvram_path.write_bytes(b"fake-tart-nvram")
    return config_path


def _list_fake_tart_vms(
    tart_home: Path,
    *,
    running_names: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Build a Tart ``list --source local --format json`` payload from ``$TART_HOME/vms``."""
    vms_dir = tart_home / "vms"
    if not vms_dir.is_dir():
        return []
    running = running_names or set()
    out: list[dict[str, Any]] = []
    for entry in sorted(vms_dir.iterdir(), key=lambda p: p.name):
        if entry.name.startswith("."):
            continue
        if entry.is_dir():
            is_running = entry.name in running
            out.append(
                {
                    "Source": "local",
                    "Name": entry.name,
                    "State": "running" if is_running else "stopped",
                    "Running": is_running,
                }
            )
    return out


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
        on_terminate: Callable[[], None] | None = None,
    ) -> None:
        self.argv = list(argv)
        self.pid = pid
        self._poll_sequence = list(poll_sequence) if poll_sequence is not None else []
        self._exit_on_terminate = exit_on_terminate
        self._on_terminate = on_terminate
        self._returncode: int | None = None
        self.terminated = False
        self.killed = False
        self.wait_calls: list[float | None] = []

    @property
    def returncode(self) -> int | None:
        return self._returncode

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
            if self._on_terminate is not None:
                self._on_terminate()

    def kill(self) -> None:
        self.killed = True
        self._returncode = -9
        if self._on_terminate is not None:
            self._on_terminate()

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


def _run_isolated_tart_recovery_subprocess(
    tmp_path: Path,
    *,
    simbox_home: Path,
    tart_home: Path,
    vm_name: str,
    running: bool = True,
    bin_dir_name: str = "fake-tart-bin",
    assert_active_token: str | None = None,
) -> dict[str, Any]:
    """Run ``MacTartVmDriver.boot_device`` in an isolated ``python -I -S`` subprocess."""
    fake_bin = tmp_path / bin_dir_name
    fake_bin.mkdir(exist_ok=True)
    fake_tart = fake_bin / "tart"
    fake_list_json = json.dumps(
        [
            {
                "Source": "local",
                "Name": vm_name,
                "State": "running" if running else "stopped",
                "Running": running,
            }
        ]
    )
    fake_tart.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "list" ]; then\n'
        f"  printf '%s\\n' '{fake_list_json}'\n"
        "  exit 0\n"
        "fi\n"
        "exit 1\n",
        encoding="utf-8",
    )
    fake_tart.chmod(0o755)
    src_root = str(Path(mac_tart_vm.__file__).resolve().parents[3])
    child_env = {
        "PATH": f"{fake_bin}:/usr/bin:/bin",
        "HOME": str(tmp_path),
    }
    child_script = (
        "import json, sys, time\n"
        "from pathlib import Path\n"
        "sys.path.insert(0, sys.argv[4])\n"
        "from simbox.paths import SimboxPaths\n"
        "from simbox.fabric.drivers.mac_tart_vm import MacTartVmDriver\n"
        "drv = MacTartVmDriver(\n"
        "    paths=SimboxPaths(home=Path(sys.argv[1])),\n"
        "    tart_home=Path(sys.argv[2]),\n"
        "    poll_interval=0.005,\n"
        ")\n"
        "expected_tok = sys.argv[5]\n"
        "if expected_tok:\n"
        "    with drv._sla_lock(timeout=5.0):\n"
        "        now = time.time()\n"
        "        active, _, _ = drv._load_and_reconcile_sla_ledger(now=now)\n"
        "    matched = [e for e in active.values() if e.get('token') == expected_tok]\n"
        "    assert matched and float(matched[0]['expires_at']) > now, (\n"
        "        f'expected unexpired active token {expected_tok!r}, got {active!r} at {now}'\n"
        "    )\n"
        "res = drv.boot_device(sys.argv[3], boot_timeout=10.0)\n"
        "out = {'ok': res.ok, 'lt': res.data.get('lifecycle_transition'), 'detail': res.detail}\n"
        "print(json.dumps(out))\n"
    )
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            "-c",
            child_script,
            str(simbox_home),
            str(tart_home),
            vm_name,
            src_root,
            assert_active_token or "",
        ],
        env=child_env,
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    result: dict[str, Any] = json.loads(proc.stdout.strip())
    return result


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
        tart_home = tmp_path / "tart-home"
        running = False
        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            if argv[1] == "--version":
                return _completed(argv, stdout="2.24.0\n")
            if argv[1] == "list":
                running_set = {"macos-26-oci"} if running else set()
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        _list_fake_tart_vms(tart_home, running_names=running_set)
                    ),
                )
            if argv[1] == "clone":
                _write_fake_tart_vm_config(tart_home, argv[3])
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
        clone_cmds = [c for c in seen_cmds if len(c) == 4 and c[1] == "clone"]
        assert len(clone_cmds) == 1
        assert clone_cmds[0][2] == oci_ref
        assert (tart_home / "vms" / "macos-26-oci" / "config.json").is_file()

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

    def test_fresh_tart_host_routes_minor_version_oci_source_end_to_end_and_rejects_mismatch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R3 #2: fresh Tart host routes matching minor-version OCI source on first apply."""
        paths = SimboxPaths(home=tmp_path / "home")
        tart_home = tmp_path / "tart-home"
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

        minor_oci = "registry.example/team/macos-26.2-base:stable"
        running = False
        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            if argv[1] == "--version":
                return _completed(argv, stdout="2.24.0\n")
            if argv[1] == "list":
                running_set = {"macos-26-2-oci"} if running else set()
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        _list_fake_tart_vms(tart_home, running_names=running_set)
                    ),
                )
            if argv[1] == "clone":
                _write_fake_tart_vm_config(tart_home, argv[3])
                return _completed(argv, returncode=0)
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.91\n")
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
        assert "macos-26" in manifest.supported_runtimes
        assert "macos-26.2" not in manifest.supported_runtimes

        # Direct PolicyRouter check: matching minor OCI source routes; disagreeing fails closed.
        router = PolicyRouter()
        routed = router.select_node(
            [manifest],
            RouteRequirements(
                step=StepKind.BOOT,
                platform="macos",
                runtime="macos-26.2",
                required_backends=(BackendKind.MAC_TART_VM,),
                source_preset=minor_oci,
            ),
        )
        assert routed.selected_node.node_id == driver.node_id
        with pytest.raises(FabricError):
            router.select_node(
                [manifest],
                RouteRequirements(
                    step=StepKind.BOOT,
                    platform="macos",
                    runtime="macos-26.2",
                    required_backends=(BackendKind.MAC_TART_VM,),
                    source_preset="registry.example/team/macos-15-base:stable",
                ),
            )

        # End-to-end plan_topology + apply_topology on a fresh 0-VM host.
        registry = DriverRegistry()
        registry.register(driver)
        spec = SimboxProjectSpec(
            project_name="fresh-minor-tart",
            devices=(
                DeviceSpec(
                    name="macos-26-2-oci",
                    platform="macos",
                    preset=minor_oci,
                    runtime="macos-26.2",
                    backend=BackendKind.MAC_TART_VM,
                ),
            ),
        )
        plan = plan_topology(spec, nodes=[manifest], registry=registry)
        assert len(plan.actions) == 1
        assert plan.actions[0].node_id == driver.node_id
        apply_res = apply_topology(spec, paths=paths, registry=registry, dry_run=False)
        assert apply_res.ok is True, apply_res.errors
        clone_cmds = [cmd for cmd in seen_cmds if len(cmd) >= 2 and cmd[1] == "clone"]
        assert len(clone_cmds) == 1
        assert clone_cmds[0][2] == minor_oci
        assert (tart_home / "vms" / "macos-26-2-oci" / "config.json").is_file()

        # Disagreeing OCI source is rejected at plan & apply without cloning.
        bad_spec = SimboxProjectSpec(
            project_name="bad-minor-tart",
            devices=(
                DeviceSpec(
                    name="macos-26-2-bad",
                    platform="macos",
                    preset="registry.example/team/macos-15-base:stable",
                    runtime="macos-26.2",
                    backend=BackendKind.MAC_TART_VM,
                ),
            ),
        )
        with pytest.raises(FabricError):
            plan_topology(bad_spec, nodes=[manifest], registry=registry)
        with pytest.raises(FabricError):
            apply_topology(bad_spec, paths=paths, registry=registry, dry_run=False)
        assert len([cmd for cmd in seen_cmds if len(cmd) >= 2 and cmd[1] == "clone"]) == 1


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
        tart_home = tmp_path / "tart-home"
        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            if argv[1] == "clone":
                _write_fake_tart_vm_config(tart_home, argv[3])
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected tart command: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
        spec = DeviceSpec(name="ci-runner-1", platform="macos", preset="macos-26-template")
        res = driver.ensure_device(spec)

        assert res.ok is True
        assert res.data["action"] == "cloned"
        assert res.data["created"] is True
        assert len(seen_cmds) == 2
        assert seen_cmds[0] == [
            "/opt/homebrew/bin/tart",
            "list",
            "--source",
            "local",
            "--format",
            "json",
        ]
        assert seen_cmds[1][:3] == ["/opt/homebrew/bin/tart", "clone", "macos-26-template"]
        assert seen_cmds[1][3].startswith("simbox-stage-")
        assert (tart_home / "vms" / "ci-runner-1" / "config.json").is_file()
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
        tart_home = tmp_path / "tart-home"
        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            if argv[1] == "clone":
                _write_fake_tart_vm_config(tart_home, argv[3])
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
        res = driver.ensure_device(spec)
        assert res.ok is True
        assert res.data["action"] == "cloned"
        assert res.data["source"] == oci_ref
        clone_cmds = [c for c in seen_cmds if len(c) == 4 and c[1] == "clone"]
        assert len(clone_cmds) == 1
        assert clone_cmds[0][2] == oci_ref
        assert (tart_home / "vms" / "macos-26-oci" / "config.json").is_file()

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

        # 1. Source mismatch rejected BEFORE dry-run or cloning (when target VM is absent).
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
        assert all(cmd[1] != "clone" for cmd in seen_cmds)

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
        """CR R2 #2 + R3 #3/#8: instance-bound per-VM provenance enables unversioned reuse."""
        paths = SimboxPaths(home=tmp_path / "home")
        tart_home = tmp_path / "tart-home"
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        _write_fake_tart_vm_config(tart_home, "preexisting-runner")
        clone_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            if argv[1] == "clone":
                clone_cmds.append(list(argv))
                _write_fake_tart_vm_config(tart_home, argv[3])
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
        assert first.data["provenance_recorded"] is True
        assert len(clone_cmds) == 1

        meta_path = driver._vm_meta_record_path("ci-runner")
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
        #    ONLY while that exact VM instance remains in live local inventory.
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
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_probe_run)

        manifest_with_minor = driver.probe_capabilities()
        assert manifest_with_minor.status is NodeStatus.READY
        assert "macos-26.2" in manifest_with_minor.supported_runtimes

        # Remove minor-runner from live inventory: stale metadata entry must NOT be advertised.
        shutil.rmtree(tart_home / "vms" / "minor-runner")
        manifest_after_delete = driver.probe_capabilities()
        assert "macos-26.2" not in manifest_after_delete.supported_runtimes

    def test_destination_name_never_overrides_recorded_clone_provenance(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R3 #1: cloning macos-15-base into VM named 'macos-26' must NOT satisfy macos-26."""
        paths = SimboxPaths(home=tmp_path / "home")
        tart_home = tmp_path / "tart-home"
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            if argv[1] == "clone":
                _write_fake_tart_vm_config(tart_home, argv[3])
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths)

        # Clone macos-15-base into a VM literally named "macos-26".
        res_15 = driver.ensure_device(
            DeviceSpec(
                name="macos-26",
                platform="macos",
                preset="macos-15-base",
                runtime="macos-15",
                backend=BackendKind.MAC_TART_VM,
            )
        )
        assert res_15.ok is True
        assert res_15.data["action"] == "cloned"

        # Later request for macos-26 with preset macos-26-base MUST fail closed!
        with pytest.raises(FabricError, match="does not match existing Tart VM"):
            driver.ensure_device(
                DeviceSpec(
                    name="macos-26",
                    platform="macos",
                    preset="macos-26-base",
                    runtime="macos-26",
                    backend=BackendKind.MAC_TART_VM,
                )
            )

        # Clone macos-15-base into a VM named "macos-26.2": probe_capabilities must NOT
        # advertise macos-26.2 from the misleading destination name!
        res_minor = driver.ensure_device(
            DeviceSpec(
                name="macos-26.2",
                platform="macos",
                preset="macos-15-base",
                runtime="macos-15",
                backend=BackendKind.MAC_TART_VM,
            )
        )
        assert res_minor.ok is True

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
            if argv[1] == "--version":
                return _completed(argv, stdout="2.24.0\n")
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_probe_run)
        manifest = driver.probe_capabilities()
        assert "macos-26.2" not in manifest.supported_runtimes

    def test_local_clone_template_uses_verified_provenance_over_display_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R12 #1: cloning from a verified local VM uses its provenance, not display name."""
        paths = SimboxPaths(home=tmp_path / "home")
        tart_home = tmp_path / "tart-home"
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        clone_cmds: list[list[str]] = []
        ecid_counter = 0

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal ecid_counter
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            if argv[1] == "clone":
                clone_cmds.append(list(argv))
                ecid_counter += 1
                _write_fake_tart_vm_config(
                    tart_home,
                    argv[3],
                    ecid=f"ecid-clone-{ecid_counter}",
                )
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths)

        # 1. Seed local VM literally named "macos-26" cloned from "macos-15-base".
        res_base = driver.ensure_device(
            DeviceSpec(
                name="macos-26",
                platform="macos",
                preset="macos-15-base",
                runtime="macos-15",
                backend=BackendKind.MAC_TART_VM,
            )
        )
        assert res_base.ok is True
        assert res_base.data["action"] == "cloned"
        assert "macos-15" in res_base.data["verified_runtimes"]
        assert "macos-26" not in res_base.data["verified_runtimes"]

        # 2. Requesting absent "ci-runner" from local template "macos-26" with
        #    runtime="macos-26" MUST fail closed (both dry-run and real) without cloning.
        clone_cmds.clear()
        conflicting = DeviceSpec(
            name="ci-runner",
            platform="macos",
            preset="macos-26",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        with pytest.raises(FabricError, match="does not match Tart clone source"):
            driver.ensure_device(conflicting, dry_run=True)
        with pytest.raises(FabricError, match="does not match Tart clone source"):
            driver.ensure_device(conflicting, dry_run=False)
        assert clone_cmds == []

        # 3. Requesting absent "ci-runner" from verified local template "macos-26" with
        #    runtime="macos-15" succeeds and records macOS 15 provenance (NOT macOS 26!).
        matching = DeviceSpec(
            name="ci-runner",
            platform="macos",
            preset="macos-26",
            runtime="macos-15",
            backend=BackendKind.MAC_TART_VM,
        )
        dry_match = driver.ensure_device(matching, dry_run=True)
        assert dry_match.ok is True
        res_runner = driver.ensure_device(matching)
        assert res_runner.ok is True
        assert res_runner.data["action"] == "cloned"
        assert "macos-15" in res_runner.data["verified_runtimes"]
        assert "macos-26" not in res_runner.data["verified_runtimes"]
        assert len(clone_cmds) == 1
        assert clone_cmds[0][2] == "macos-26"

        # 4. Omitting runtime still propagates verified macOS 15 provenance (never "macos-26").
        res_no_rt = driver.ensure_device(
            DeviceSpec(
                name="ci-runner-no-rt",
                platform="macos",
                preset="macos-26",
                runtime=None,
                backend=BackendKind.MAC_TART_VM,
            )
        )
        assert res_no_rt.ok is True
        assert "macos-15" in res_no_rt.data["verified_runtimes"]
        assert "macos-26" not in res_no_rt.data["verified_runtimes"]

        # 5. Chained hop-3 clone from "ci-runner" also preserves macOS 15 provenance.
        with pytest.raises(FabricError, match="does not match Tart clone source"):
            driver.ensure_device(
                DeviceSpec(
                    name="ci-hop3",
                    platform="macos",
                    preset="ci-runner",
                    runtime="macos-26",
                    backend=BackendKind.MAC_TART_VM,
                )
            )
        res_hop3 = driver.ensure_device(
            DeviceSpec(
                name="ci-hop3",
                platform="macos",
                preset="ci-runner",
                runtime="macos-15",
                backend=BackendKind.MAC_TART_VM,
            )
        )
        assert res_hop3.ok is True
        assert "macos-15" in res_hop3.data["verified_runtimes"]
        assert "macos-26" not in res_hop3.data["verified_runtimes"]

        # 6. Inverse control A: unprovenanced external local template keeps name-based matching.
        _write_fake_tart_vm_config(tart_home, "macos-26-gold", ecid="external-gold-26")
        with pytest.raises(FabricError, match="does not match Tart clone source"):
            driver.ensure_device(
                DeviceSpec(
                    name="ci-from-gold",
                    platform="macos",
                    preset="macos-26-gold",
                    runtime="macos-15",
                    backend=BackendKind.MAC_TART_VM,
                )
            )
        res_gold = driver.ensure_device(
            DeviceSpec(
                name="ci-from-gold",
                platform="macos",
                preset="macos-26-gold",
                runtime="macos-26",
                backend=BackendKind.MAC_TART_VM,
            )
        )
        assert res_gold.ok is True
        assert "macos-26" in res_gold.data["verified_runtimes"]

        # 7. Inverse control B: externally replacing "macos-26" invalidates stale macOS 15
        #    provenance so name-based matching resumes for the replacement VM.
        shutil.rmtree(tart_home / "vms" / "macos-26")
        _write_fake_tart_vm_config(tart_home, "macos-26", ecid="replaced-real-macos-26")
        with pytest.raises(FabricError, match="does not match Tart clone source"):
            driver.ensure_device(
                DeviceSpec(
                    name="ci-after-replace",
                    platform="macos",
                    preset="macos-26",
                    runtime="macos-15",
                    backend=BackendKind.MAC_TART_VM,
                )
            )
        res_replaced = driver.ensure_device(
            DeviceSpec(
                name="ci-after-replace",
                platform="macos",
                preset="macos-26",
                runtime="macos-26",
                backend=BackendKind.MAC_TART_VM,
            )
        )
        assert res_replaced.ok is True
        assert "macos-26" in res_replaced.data["verified_runtimes"]
        assert "macos-15" not in res_replaced.data["verified_runtimes"]

    def test_local_clone_template_fails_closed_on_inspection_error_and_mid_clone_swap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R12 #1 sibling: I/O error inspecting template or mid-clone swap fails closed."""
        paths = SimboxPaths(home=tmp_path / "home")
        tart_home = tmp_path / "tart-home"
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        swap_template_during_clone = False
        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            if argv[1] == "clone":
                _write_fake_tart_vm_config(tart_home, argv[3], ecid=f"ecid-{argv[3]}")
                if swap_template_during_clone and argv[2] == "macos-26":
                    shutil.rmtree(tart_home / "vms" / "macos-26")
                    _write_fake_tart_vm_config(tart_home, "macos-26", ecid="swapped-mid-clone")
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths)

        # Seed "macos-26" with verified macOS 15 provenance.
        assert (
            driver.ensure_device(
                DeviceSpec(
                    name="macos-26",
                    platform="macos",
                    preset="macos-15-base",
                    runtime="macos-15",
                    backend=BackendKind.MAC_TART_VM,
                )
            ).ok
            is True
        )

        # Part A: transient EIO inspecting template config.json MUST NOT fall back to display name.
        real_read_bounded = mac_tart_vm.read_bounded_regular_bytes
        tpl_cfg = (tart_home / "vms" / "macos-26" / "config.json").resolve()

        def _eio_on_tpl_config(path: Path, max_bytes: int) -> bytes:
            if path.resolve() == tpl_cfg:
                raise OSError(errno.EIO, "transient read error on template config")
            return real_read_bounded(path, max_bytes)

        monkeypatch.setattr(mac_tart_vm, "read_bounded_regular_bytes", _eio_on_tpl_config)
        with pytest.raises(FabricError, match="Unable to inspect local Tart template"):
            driver.ensure_device(
                DeviceSpec(
                    name="ci-eio",
                    platform="macos",
                    preset="macos-26",
                    runtime="macos-26",
                    backend=BackendKind.MAC_TART_VM,
                )
            )
        monkeypatch.setattr(mac_tart_vm, "read_bounded_regular_bytes", real_read_bounded)

        # Part B: template replaced mid-clone MUST fail closed and never publish or run tart delete.
        swap_template_during_clone = True
        with pytest.raises(FabricError, match="changed or became unreadable during clone"):
            driver.ensure_device(
                DeviceSpec(
                    name="ci-swapped",
                    platform="macos",
                    preset="macos-26",
                    runtime="macos-15",
                    backend=BackendKind.MAC_TART_VM,
                )
            )
        assert not (tart_home / "vms" / "ci-swapped").exists()
        assert all("delete" not in cmd for cmd in seen_cmds)

    def test_ensure_device_reconciles_existing_destination_before_reading_clone_template(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R13 #1: existing VM reconciles from its own provenance even if template EIOs."""
        paths = SimboxPaths(home=tmp_path / "home")
        tart_home = tmp_path / "tart-home"
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        clone_cmds: list[list[str]] = []
        ecid_seq = 0

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal ecid_seq
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            if argv[1] == "clone":
                clone_cmds.append(list(argv))
                ecid_seq += 1
                _write_fake_tart_vm_config(tart_home, argv[3], ecid=f"ecid-r13-{ecid_seq}")
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths)

        # Seed local template "macos-26" (verified macOS 15) and existing "ci-runner" from it.
        assert (
            driver.ensure_device(
                DeviceSpec(
                    name="macos-26",
                    platform="macos",
                    preset="macos-15-base",
                    runtime="macos-15",
                    backend=BackendKind.MAC_TART_VM,
                )
            ).ok
            is True
        )
        assert (
            driver.ensure_device(
                DeviceSpec(
                    name="ci-runner",
                    platform="macos",
                    preset="macos-26",
                    runtime="macos-15",
                    backend=BackendKind.MAC_TART_VM,
                )
            ).ok
            is True
        )
        clone_cmds.clear()

        # Inject EIO on the clone template's config.json (NOT ci-runner's config.json!).
        real_read_bounded = mac_tart_vm.read_bounded_regular_bytes
        tpl_cfg = (tart_home / "vms" / "macos-26" / "config.json").resolve()
        tpl_reads = 0

        def _eio_on_template(path: Path, max_bytes: int) -> bytes:
            nonlocal tpl_reads
            if path.resolve() == tpl_cfg:
                tpl_reads += 1
                raise OSError(errno.EIO, "template config I/O error")
            return real_read_bounded(path, max_bytes)

        monkeypatch.setattr(mac_tart_vm, "read_bounded_regular_bytes", _eio_on_template)

        # 1. Existing destination with runtime=None MUST succeed without reading template.
        res_no_rt = driver.ensure_device(
            DeviceSpec(
                name="ci-runner",
                platform="macos",
                preset="macos-26",
                runtime=None,
                backend=BackendKind.MAC_TART_VM,
            )
        )
        assert res_no_rt.ok is True
        assert res_no_rt.data["action"] == "exists"
        assert tpl_reads == 0

        # 2. Existing destination with matching runtime="macos-15" MUST succeed (real + dry_run).
        res_match = driver.ensure_device(
            DeviceSpec(
                name="ci-runner",
                platform="macos",
                preset="macos-26",
                runtime="macos-15",
                backend=BackendKind.MAC_TART_VM,
            )
        )
        assert res_match.ok is True
        assert res_match.data["action"] == "exists"
        dry_match = driver.ensure_device(
            DeviceSpec(
                name="ci-runner",
                platform="macos",
                preset="macos-26",
                runtime="macos-15",
                backend=BackendKind.MAC_TART_VM,
            ),
            dry_run=True,
        )
        assert dry_match.ok is True
        assert tpl_reads == 0

        # 3. Existing destination with conflicting runtime="macos-26" rejects from ci-runner's
        #    own provenance WITHOUT reading template.
        with pytest.raises(FabricError, match="does not match existing Tart VM"):
            driver.ensure_device(
                DeviceSpec(
                    name="ci-runner",
                    platform="macos",
                    preset="macos-26",
                    runtime="macos-26",
                    backend=BackendKind.MAC_TART_VM,
                )
            )
        assert tpl_reads == 0

        # 4. Inverse control: absent destination "ci-new" MUST still fail closed on template EIO
        #    even when runtime=None so an unreadable template can never be cloned unverified.
        with pytest.raises(FabricError, match="Unable to inspect local Tart template"):
            driver.ensure_device(
                DeviceSpec(
                    name="ci-new",
                    platform="macos",
                    preset="macos-26",
                    runtime=None,
                    backend=BackendKind.MAC_TART_VM,
                )
            )
        assert tpl_reads >= 1
        assert clone_cmds == []

        # 5. Deleting the template completely still allows reusing existing "ci-runner".
        monkeypatch.setattr(mac_tart_vm, "read_bounded_regular_bytes", real_read_bounded)
        shutil.rmtree(tart_home / "vms" / "macos-26")
        res_after_tpl_gone = driver.ensure_device(
            DeviceSpec(
                name="ci-runner",
                platform="macos",
                preset="macos-26",
                runtime="macos-15",
                backend=BackendKind.MAC_TART_VM,
            )
        )
        assert res_after_tpl_gone.ok is True
        assert res_after_tpl_gone.data["action"] == "exists"

    def test_clone_provenance_bound_to_vm_instance_rejects_external_replacement(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R3 #3: deleting & recreating a VM externally invalidates old provenance."""
        paths = SimboxPaths(home=tmp_path / "home")
        tart_home = tmp_path / "tart-home"
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            sys_res = _sysctl_response(argv)
            if sys_res is not None:
                return sys_res
            if argv[1] == "--version":
                return _completed(argv, stdout="2.24.0\n")
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            if argv[1] == "clone":
                _write_fake_tart_vm_config(
                    tart_home,
                    argv[3],
                    ecid="orig-ecid-26-2",
                    mac_address="52:54:00:aa:bb:01",
                )
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths)

        spec = DeviceSpec(
            name="ci-runner",
            platform="macos",
            preset="macos-26.2-base",
            runtime="macos-26.2",
            backend=BackendKind.MAC_TART_VM,
        )
        assert driver.ensure_device(spec).data["action"] == "cloned"
        assert driver.ensure_device(spec).data["action"] == "exists"

        # Enable Darwin probe and confirm macos-26.2 is advertised for the original clone.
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
        assert "macos-26.2" in driver.probe_capabilities().supported_runtimes

        # Simulate operator externally deleting ci-runner and recreating from another image.
        shutil.rmtree(tart_home / "vms" / "ci-runner")
        _write_fake_tart_vm_config(
            tart_home,
            "ci-runner",
            ecid="replacement-ecid-15",
            mac_address="52:54:00:cc:dd:02",
        )

        # Capability probe must NOT advertise the deleted VM's runtime!
        assert "macos-26.2" not in driver.probe_capabilities().supported_runtimes

        # ensure_device must reject the replacement VM and prune the stale provenance record.
        with pytest.raises(FabricError, match="does not match existing Tart VM"):
            driver.ensure_device(spec)
        assert not driver._vm_meta_record_path("ci-runner").exists()

        # Also test unverifiable identity (missing config.json) fails closed without trusting.
        spec2 = DeviceSpec(
            name="ci-unverified",
            platform="macos",
            preset="macos-26.2-base",
            runtime="macos-26.2",
            backend=BackendKind.MAC_TART_VM,
        )
        assert driver.ensure_device(spec2).data["action"] == "cloned"
        (tart_home / "vms" / "ci-unverified" / "config.json").unlink()
        assert "macos-26.2" not in driver.probe_capabilities().supported_runtimes
        with pytest.raises(FabricError, match="does not match existing Tart VM"):
            driver.ensure_device(spec2)

    def test_guest_disk_replacement_invalidates_provenance_while_writes_and_mac_changes_preserve_it(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R4 #1 & #5: disk replacement invalidates provenance; writes & MAC changes keep it."""
        paths = SimboxPaths(home=tmp_path / "home")
        tart_home = tmp_path / "tart-home"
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

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            sys_res = _sysctl_response(argv)
            if sys_res is not None:
                return sys_res
            if argv[1] == "--version":
                return _completed(argv, stdout="2.24.0\n")
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            if argv[1] == "clone":
                _write_fake_tart_vm_config(
                    tart_home,
                    argv[3],
                    ecid="stable-ecid-26",
                    mac_address="52:54:00:11:22:33",
                )
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths)

        spec = DeviceSpec(
            name="ci-disk-test",
            platform="macos",
            preset="macos-26.2-base",
            runtime="macos-26.2",
            backend=BackendKind.MAC_TART_VM,
        )
        assert driver.ensure_device(spec).data["action"] == "cloned"
        assert "macos-26.2" in driver.probe_capabilities().supported_runtimes

        # 1. Ordinary in-place guest writes (changing size & mtime of disk.img) preserve provenance!
        disk_path = tart_home / "vms" / "ci-disk-test" / "disk.img"
        with disk_path.open("r+b") as fh:
            fh.seek(0, os.SEEK_END)
            fh.write(b"ordinary-guest-os-write-payload")
        assert driver.ensure_device(spec).data["action"] == "exists"
        assert "macos-26.2" in driver.probe_capabilities().supported_runtimes

        # 2. `tart set ci-disk-test --random-mac` (changing macAddress in config.json) preserves it!
        config_path = tart_home / "vms" / "ci-disk-test" / "config.json"
        cfg = json.loads(config_path.read_text(encoding="utf-8"))
        cfg["macAddress"] = "52:54:00:99:88:77"
        config_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        assert driver.ensure_device(spec).data["action"] == "exists"
        assert "macos-26.2" in driver.probe_capabilities().supported_runtimes

        # 2b. CR R9 #4: Guest NVRAM updates/replacement (changing nvram.bin contents & inode)
        #     preserve provenance because NVRAM presence is checked separately from fingerprint!
        nvram_path = tart_home / "vms" / "ci-disk-test" / "nvram.bin"
        nvram_new = tart_home / "vms" / "ci-disk-test" / "nvram.bin.new"
        nvram_new.write_bytes(b"updated-guest-boot-nvram-state")
        os.replace(nvram_new, nvram_path)
        assert driver.ensure_device(spec).data["action"] == "exists"
        assert "macos-26.2" in driver.probe_capabilities().supported_runtimes

        # 3. Replacing disk.img (keeping VM directory, ecid, hardwareModel, macAddress identical!)
        #    MUST invalidate stale runtime provenance in both probe_capabilities and ensure_device!
        replacement_tmp = tart_home / "vms" / "ci-disk-test" / "disk.img.new"
        replacement_tmp.write_bytes(b"macos-15-replacement-disk-image")
        os.replace(replacement_tmp, disk_path)

        assert "macos-26.2" not in driver.probe_capabilities().supported_runtimes
        with pytest.raises(FabricError, match="does not match existing Tart VM"):
            driver.ensure_device(spec)
        assert not driver._vm_meta_record_path("ci-disk-test").exists()

    def test_provenance_records_and_pruning_are_scoped_to_effective_tart_home_store(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R4 #2 + R5 #1/#3: subprocesses, disk checks, and provenance share TART_HOME."""
        paths = SimboxPaths(home=tmp_path / "home")
        inherited_store = tmp_path / "tart-store-inherited"
        store_a = tmp_path / "tart-store-a"
        store_b = tmp_path / "tart-store-b"
        for store in (inherited_store, store_a, store_b):
            (store / "tmp").mkdir(parents=True, exist_ok=True)
            (store / "cache").mkdir(parents=True, exist_ok=True)
            (store / "vms").mkdir(parents=True, exist_ok=True)

        # Inherited environment points to a THIRD store; explicit `tart_home` overrides MUST
        # propagate via child `env["TART_HOME"]` so inherited_store is never touched!
        monkeypatch.setenv("TART_HOME", str(inherited_store))
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        running_by_store: dict[Path, set[str]] = {
            inherited_store.resolve(): set(),
            store_a.resolve(): set(),
            store_b.resolve(): set(),
        }
        seen_env_stores: list[Path] = []

        def _fake_run(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            child_env = kw.get("env")
            assert isinstance(child_env, dict) and "TART_HOME" in child_env
            store = Path(child_env["TART_HOME"]).resolve()
            seen_env_stores.append(store)
            assert store != inherited_store.resolve(), "must not leak inherited TART_HOME"
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        _list_fake_tart_vms(store, running_names=running_by_store[store])
                    ),
                )
            if argv[1] == "clone":
                _write_fake_tart_vm_config(store, argv[3])
                return _completed(argv, returncode=0)
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.61\n")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)

        driver_a = MacTartVmDriver(paths=paths, tart_home=store_a, poll_interval=0.005)
        driver_b = MacTartVmDriver(paths=paths, tart_home=store_b, poll_interval=0.005)

        spec_a = DeviceSpec(
            name="ci-runner",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        # 1. Clone ci-runner in store A (driver_a passes store_a via env["TART_HOME"]).
        assert driver_a.ensure_device(spec_a).data["action"] == "cloned"
        record_a = driver_a._vm_meta_record_path("ci-runner")
        assert record_a.is_file()

        # 2. Ensure another VM in store B (which does NOT contain ci-runner!):
        #    pruning in store B MUST NOT delete store A's ci-runner provenance record!
        spec_b = DeviceSpec(
            name="other-vm",
            platform="macos",
            preset="macos-15-base",
            runtime="macos-15",
            backend=BackendKind.MAC_TART_VM,
        )
        assert driver_b.ensure_device(spec_b).data["action"] == "cloned"
        record_b = driver_b._vm_meta_record_path("other-vm")
        assert record_b.is_file()
        assert record_a.is_file()

        # 3. Store A still accepts ci-runner with runtime="macos-26".
        reuse_a = driver_a.ensure_device(spec_a)
        assert reuse_a.ok is True
        assert reuse_a.data["action"] == "exists"

        # 4. Verify `boot_device` (`subprocess.Popen`) ALSO passes TART_HOME == store_a!
        spawn_envs: list[dict[str, str]] = []

        def _fake_popen(argv: list[str], **kw: Any) -> _FakePopen:
            spawn_envs.append(dict(kw["env"]))
            running_by_store[store_a.resolve()].add("ci-runner")
            return _FakePopen(argv)

        monkeypatch.setattr(mac_tart_vm.subprocess, "Popen", _fake_popen)
        boot_a = driver_a.boot_device("ci-runner", boot_timeout=5.0)
        assert boot_a.ok is True
        assert len(spawn_envs) == 1
        assert Path(spawn_envs[0]["TART_HOME"]).resolve() == store_a.resolve()

        # 5. Deleting ci-runner from store A and running ensure in store A DOES prune record_a,
        #    while store B's record_b remains untouched!
        shutil.rmtree(store_a / "vms" / "ci-runner")
        running_by_store[store_a.resolve()].discard("ci-runner")
        other_a = DeviceSpec(
            name="other-a",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        assert driver_a.ensure_device(other_a).data["action"] == "cloned"
        assert not record_a.exists()
        assert record_b.is_file()
        assert inherited_store.resolve() not in seen_env_stores

    def test_clone_metadata_write_failure_recovers_across_fresh_process_without_delete(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R3 #4 + R4 PRRC + R5 #2 + R6 #2/#3/#5: identity-verified recovery & atomic publish."""
        paths = SimboxPaths(home=tmp_path / "home")
        tart_home = tmp_path / "tart-home"
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        _write_fake_tart_vm_config(tart_home, "existing-other")
        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            if argv[1] == "clone":
                _write_fake_tart_vm_config(tart_home, argv[3])
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd (must never call delete or rename): {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths)

        fail_final_meta_write = True
        real_atomic_write_bytes = mac_tart_vm.atomic_write_bytes

        def _flaky_write(path: Path, content: bytes, *, mode: int | None = None) -> None:
            # Fail ONLY the final provenance record write (NOT destination-scoped staging journals).
            if (
                fail_final_meta_write
                and "tart-vm-meta" in path.parts
                and "staging" not in path.parts
            ):
                raise OSError(errno.ENOSPC, "No space left on device")
            real_atomic_write_bytes(path, content, mode=mode)

        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", _flaky_write)

        # Part A: Metadata write fails with ENOSPC -> NO `tart delete`, `ci-runner` not yet
        # published, staging clone + durable staging journal (with clone_completed=True and
        # staged_identity) preserved -> FRESH process verifies identity and publishes atomically!
        spec = DeviceSpec(
            name="ci-runner",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        with pytest.raises(FabricError, match="Preserved staged clone"):
            driver.ensure_device(spec)

        assert all(cmd[1] not in ("delete", "rename") for cmd in seen_cmds)
        assert not driver._vm_meta_record_path("ci-runner").exists()
        clones_before_retry = [c for c in seen_cmds if c[1] == "clone"]
        assert len(clones_before_retry) == 1
        stage_runner = clones_before_retry[0][3]
        stage_journal = driver._vm_staging_record_path("ci-runner", stage_runner)
        assert stage_journal.is_file()
        stage_doc = json.loads(stage_journal.read_text(encoding="utf-8"))
        assert stage_doc["clone_completed"] is True
        assert isinstance(stage_doc["staged_identity"], dict)
        assert not (tart_home / "vms" / "ci-runner").exists()

        # Operator frees space and starts a BRAND-NEW `simbox up` process (fresh driver instance)!
        fail_final_meta_write = False
        fresh_driver = MacTartVmDriver(paths=paths)
        recovered = fresh_driver.ensure_device(spec)
        assert recovered.ok is True
        assert recovered.data["action"] == "cloned"
        assert recovered.data["recovered_from_staging"] is True
        # Did NOT re-clone — verified staged identity and published atomically!
        assert len([c for c in seen_cmds if c[1] == "clone"]) == 1
        assert (tart_home / "vms" / "ci-runner").is_dir()
        assert not (tart_home / "vms" / stage_runner).exists()
        assert fresh_driver._vm_meta_record_path("ci-runner").is_file()
        assert not fresh_driver._vm_staging_record_path("ci-runner", stage_runner).exists()

        # Third process cleanly reuses published ci-runner with verified provenance!
        third_driver = MacTartVmDriver(paths=paths)
        assert third_driver.ensure_device(spec).data["action"] == "exists"

        # Part A2 (CR R6 PRRC_kwDOWLcHvc8AAAABJGjPLQ): Replacing the STAGED VM between
        # final metadata ENOSPC and fresh-process retry MUST fail closed without promoting!
        fail_final_meta_write = True
        spec_tampered = DeviceSpec(
            name="ci-tampered-stage",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        with pytest.raises(FabricError, match="Preserved staged clone"):
            driver.ensure_device(spec_tampered)

        tampered_stage = [c for c in seen_cmds if c[1] == "clone"][-1][3]
        shutil.rmtree(tart_home / "vms" / tampered_stage)
        _write_fake_tart_vm_config(
            tart_home,
            tampered_stage,
            ecid="attacker-replaced-stage-ecid",
        )

        fail_final_meta_write = False
        with pytest.raises(FabricError, match="failed identity verification"):
            MacTartVmDriver(paths=paths).ensure_device(spec_tampered)
        assert not (tart_home / "vms" / "ci-tampered-stage").exists()
        assert not driver._vm_meta_record_path("ci-tampered-stage").exists()
        assert all(cmd[1] not in ("delete", "rename") for cmd in seen_cmds)

        # Part B: Out-of-band VM created at `ci-raced` between ENOSPC and fresh-process retry!
        # The out-of-band VM MUST NEVER be deleted or overwritten, and retry MUST fail closed!
        fail_final_meta_write = True
        spec_raced = DeviceSpec(
            name="ci-raced",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        with pytest.raises(FabricError, match="Preserved staged clone"):
            driver.ensure_device(spec_raced)

        # Out-of-band operator creates `ci-raced` from a different image before retry!
        _write_fake_tart_vm_config(
            tart_home,
            "ci-raced",
            ecid="out-of-band-replacement-ecid",
        )

        fail_final_meta_write = False
        fresh_raced_driver = MacTartVmDriver(paths=paths)
        with pytest.raises(FabricError, match="does not match existing Tart VM"):
            fresh_raced_driver.ensure_device(spec_raced)

        # Out-of-band VM is completely untouched and ZERO `tart delete` commands were issued!
        raced_cfg = json.loads(
            (tart_home / "vms" / "ci-raced" / "config.json").read_text(encoding="utf-8")
        )
        assert raced_cfg["ecid"] == "out-of-band-replacement-ecid"
        assert all(cmd[1] not in ("delete", "rename") for cmd in seen_cmds)

        # Part C (CR R6 #2): Out-of-band VM created concurrently right before atomic no-replace
        # commit MUST NOT be overwritten; unpublished metadata is removed and stage+journal kept!
        base_try_rename = mac_tart_vm.try_rename_noreplace

        def _racy_external_destination_publish(src: Path, dst: Path) -> bool | None:
            if dst.name == "ci-occupied":
                _write_fake_tart_vm_config(
                    tart_home,
                    "ci-occupied",
                    ecid="concurrent-external-vm-ecid",
                )
            return base_try_rename(src, dst)

        monkeypatch.setattr(mac_tart_vm, "try_rename_noreplace", _racy_external_destination_publish)
        spec_occupied = DeviceSpec(
            name="ci-occupied",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        occ_res = fresh_raced_driver.ensure_device(spec_occupied)
        assert occ_res.ok is False
        assert occ_res.data["action"] == "destination_exists"
        assert occ_res.data["state"] == "unknown"
        assert occ_res.data["stage_retained"] is True
        occ_stage = str(occ_res.data["staging_name"])
        assert (tart_home / "vms" / occ_stage).is_dir()
        assert fresh_raced_driver._vm_staging_record_path("ci-occupied", occ_stage).is_file()
        assert not fresh_raced_driver._vm_meta_record_path("ci-occupied").exists()
        # External destination VM was NEVER overwritten!
        occ_cfg = json.loads(
            (tart_home / "vms" / "ci-occupied" / "config.json").read_text(encoding="utf-8")
        )
        assert occ_cfg["ecid"] == "concurrent-external-vm-ecid"

        # When atomic no-replace rename is unavailable (`None`), fail closed preserving stage.
        monkeypatch.setattr(mac_tart_vm, "try_rename_noreplace", lambda _s, _d: None)
        spec_unsup = DeviceSpec(
            name="ci-unsup",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        unsup_res = fresh_raced_driver.ensure_device(spec_unsup)
        assert unsup_res.ok is False
        assert unsup_res.data["action"] == "atomic_publish_unsupported"
        assert unsup_res.data["state"] == "absent"
        assert unsup_res.data["stage_retained"] is True
        unsup_stage = str(unsup_res.data["staging_name"])
        assert (tart_home / "vms" / unsup_stage).is_dir()
        assert fresh_raced_driver._vm_staging_record_path("ci-unsup", unsup_stage).is_file()
        assert not fresh_raced_driver._vm_meta_record_path("ci-unsup").exists()
        monkeypatch.setattr(mac_tart_vm, "try_rename_noreplace", base_try_rename)

        # Missing staged source directory in `_publish_staged_vm_noreplace` MUST fail cleanly!
        missing_status, missing_detail = fresh_raced_driver._publish_staged_vm_noreplace(
            "simbox-stage-nonexistent",
            "ci-missing-target",
            expected_identity={"dir_dev": 1, "dir_ino": 1, "disk_dev": 1, "disk_ino": 1},
        )
        assert missing_status == "publish_failed"
        assert "missing" in missing_detail.lower()

        # Part D (CR R6 #5): Fresh retry with a DIFFERENT source/runtime does NOT promote a
        # mismatched staging clone AND retains the old macOS 26 stage + per-transaction journal!
        fail_final_meta_write = True
        spec_26 = DeviceSpec(
            name="ci-switch",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        with pytest.raises(FabricError, match="Preserved staged clone"):
            driver.ensure_device(spec_26)
        stage_26 = [c for c in seen_cmds if c[1] == "clone"][-1][3]
        assert driver._vm_staging_record_path("ci-switch", stage_26).is_file()

        fail_final_meta_write = False
        spec_15 = DeviceSpec(
            name="ci-switch",
            platform="macos",
            preset="macos-15-base",
            runtime="macos-15",
            backend=BackendKind.MAC_TART_VM,
        )
        switch_res = MacTartVmDriver(paths=paths).ensure_device(spec_15)
        assert switch_res.ok is True
        assert switch_res.data["recovered_from_staging"] is False
        assert "macos-15" in switch_res.data["verified_runtimes"]
        assert "macos-26" not in switch_res.data["verified_runtimes"]
        # Old macOS 26 staging VM AND its per-transaction journal remain intact for cleanup/retry!
        assert (tart_home / "vms" / stage_26).is_dir()
        assert driver._vm_staging_record_path("ci-switch", stage_26).is_file()
        assert all(cmd[1] not in ("delete", "rename") for cmd in seen_cmds)

    def test_failed_clone_reconciles_stage_retaining_journal_when_stage_exists(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R6 #1 + R7 #4: failed clone retains unverified stage and retry recovers safely."""
        paths = SimboxPaths(home=tmp_path / "home")
        tart_home = tmp_path / "tart-home"
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        clone_mode = "create_then_fail"
        seen_cmds: list[list[str]] = []
        clone_ecid_seq = 0

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal clone_ecid_seq
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                # Simulate real Tart: only directories containing config.json appear in `tart list`.
                vms = [
                    entry
                    for entry in _list_fake_tart_vms(tart_home)
                    if (tart_home / "vms" / entry["Name"] / "config.json").is_file()
                ]
                return _completed(argv, stdout=_tart_list_payload(vms))
            if argv[1] == "clone":
                stage = argv[3]
                clone_ecid_seq += 1
                if clone_mode == "create_then_fail":
                    # Tart 2.24.0 moved the clone into local storage, then failed reclamation.
                    _write_fake_tart_vm_config(
                        tart_home, stage, ecid=f"unverified-ecid-{clone_ecid_seq}"
                    )
                    return _completed(argv, returncode=1, stderr="disk space reclamation failed")
                if clone_mode == "partial_dir_then_fail":
                    # Partial VM dir created without config.json (not visible in `tart list`).
                    (tart_home / "vms" / stage).mkdir(parents=True, exist_ok=True)
                    (tart_home / "vms" / stage / "disk.img").write_bytes(b"partial")
                    return _completed(argv, returncode=1, stderr="interrupted clone")
                if clone_mode == "fail_cleanly":
                    return _completed(argv, returncode=1, stderr="network error before create")
                if clone_mode == "succeed":
                    _write_fake_tart_vm_config(
                        tart_home, stage, ecid=f"verified-ecid-{clone_ecid_seq}"
                    )
                    return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths)

        # Case 1: `tart clone` creates staged VM then exits non-zero -> journal retained with
        # `clone_completed=False`. Retry NEVER promotes the unverified stage; it retains it
        # separately and recovers via a fresh verified transaction!
        spec_a = DeviceSpec(
            name="ci-reclaim-fail",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        res_a = driver.ensure_device(spec_a)
        assert res_a.ok is False
        assert res_a.data["action"] == "clone_failed"
        assert res_a.data["stage_retained"] is True
        stage_a = str(res_a.data["staging_name"])
        journal_a = driver._vm_staging_record_path("ci-reclaim-fail", stage_a)
        assert journal_a.is_file()
        doc_a = json.loads(journal_a.read_text(encoding="utf-8"))
        assert doc_a["clone_completed"] is False
        assert doc_a["staged_identity"] is None

        clone_mode = "succeed"
        recovered_a = MacTartVmDriver(paths=paths).ensure_device(spec_a)
        assert recovered_a.ok is True
        assert recovered_a.data["action"] == "cloned"
        assert recovered_a.data["recovered_from_staging"] is False
        assert recovered_a.data["retained_unverified_stages"] == [stage_a]
        # Unverified stage_a and its journal were NEVER promoted and NEVER deleted!
        assert (tart_home / "vms" / stage_a).is_dir()
        assert journal_a.is_file()
        published_cfg_a = json.loads(
            (tart_home / "vms" / "ci-reclaim-fail" / "config.json").read_text(encoding="utf-8")
        )
        assert published_cfg_a["ecid"].startswith("verified-ecid-")

        # Case 2: Partial stage dir (without config.json, invisible to `tart list`) ALSO retains
        # its journal across `_prune_absent_vm_meta` and is never promoted on retry!
        clone_mode = "partial_dir_then_fail"
        spec_partial = DeviceSpec(
            name="ci-partial-fail",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        res_partial = driver.ensure_device(spec_partial)
        assert res_partial.ok is False
        assert res_partial.data["stage_retained"] is True
        stage_partial = str(res_partial.data["staging_name"])
        assert driver._vm_staging_record_path("ci-partial-fail", stage_partial).is_file()
        clone_mode = "succeed"
        recovered_partial = MacTartVmDriver(paths=paths).ensure_device(spec_partial)
        assert recovered_partial.ok is True
        assert recovered_partial.data["retained_unverified_stages"] == [stage_partial]
        assert driver._vm_staging_record_path("ci-partial-fail", stage_partial).is_file()
        assert (tart_home / "vms" / stage_partial).is_dir()

        # Case 3: `tart clone` fails BEFORE creating any stage -> absence confirmed, retired!
        clone_mode = "fail_cleanly"
        spec_clean = DeviceSpec(
            name="ci-clean-fail",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        res_clean = driver.ensure_device(spec_clean)
        assert res_clean.ok is False
        assert res_clean.data["action"] == "clone_failed"
        assert res_clean.data["stage_retained"] is False
        stage_clean = str(res_clean.data["staging_name"])
        assert not driver._vm_staging_record_path("ci-clean-fail", stage_clean).exists()

        # Subsequent retry after clean failure succeeds with no retained unverified stages!
        clone_mode = "succeed"
        ok_clean = MacTartVmDriver(paths=paths).ensure_device(spec_clean)
        assert ok_clean.ok is True
        assert ok_clean.data["action"] == "cloned"
        assert ok_clean.data["retained_unverified_stages"] == []
        assert all(cmd[1] not in ("delete", "rename") for cmd in seen_cmds)

    def test_staging_completion_write_failure_recovers_via_new_transaction(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R7 #4: ENOSPC on completion-journal write recovers cleanly via a new transaction."""
        paths = SimboxPaths(home=tmp_path / "home")
        tart_home = tmp_path / "tart-home"
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        seen_cmds: list[list[str]] = []
        clone_seq = 0

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal clone_seq
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            if argv[1] == "clone":
                clone_seq += 1
                _write_fake_tart_vm_config(tart_home, argv[3], ecid=f"clone-ecid-{clone_seq}")
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        real_atomic_write_bytes = mac_tart_vm.atomic_write_bytes
        fail_completion_commit = True

        def _fail_completion_write(path: Path, content: bytes, *, mode: int | None = None) -> None:
            # Fail ONLY the post-clone completion commit (`clone_completed=True`) in staging!
            if (
                fail_completion_commit
                and "staging" in path.parts
                and b'"clone_completed": true' in content
            ):
                raise OSError(errno.ENOSPC, "No space left on device")
            real_atomic_write_bytes(path, content, mode=mode)

        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", _fail_completion_write)

        driver = MacTartVmDriver(paths=paths)
        spec = DeviceSpec(
            name="ci-commit-fail",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        with pytest.raises(FabricError, match="Failed to commit verified staging identity"):
            driver.ensure_device(spec)

        stage_1 = next(c for c in seen_cmds if c[1] == "clone")[3]
        journal_1 = driver._vm_staging_record_path("ci-commit-fail", stage_1)
        assert journal_1.is_file()
        assert json.loads(journal_1.read_text(encoding="utf-8"))["clone_completed"] is False
        assert (tart_home / "vms" / stage_1).is_dir()
        assert not (tart_home / "vms" / "ci-commit-fail").exists()

        # Operator frees space and runs a fresh `simbox up` process: MUST NOT stay wedged,
        # MUST NOT promote unverified stage_1, retains stage_1 separately, and succeeds via stage_2!
        fail_completion_commit = False
        fresh = MacTartVmDriver(paths=paths)
        res = fresh.ensure_device(spec)
        assert res.ok is True
        assert res.data["action"] == "cloned"
        assert res.data["recovered_from_staging"] is False
        assert res.data["retained_unverified_stages"] == [stage_1]
        assert len([c for c in seen_cmds if c[1] == "clone"]) == 2
        assert (tart_home / "vms" / stage_1).is_dir()
        assert journal_1.is_file()
        published_cfg = json.loads(
            (tart_home / "vms" / "ci-commit-fail" / "config.json").read_text(encoding="utf-8")
        )
        assert published_cfg["ecid"] == "clone-ecid-2"
        assert all(cmd[1] not in ("delete", "rename") for cmd in seen_cmds)

        # Bounded retention cap prevents unbounded disk exhaustion across repeated failures.
        fail_completion_commit = True
        cap_spec = DeviceSpec(
            name="ci-cap-stages",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        for _ in range(mac_tart_vm._MAX_RETAINED_UNVERIFIED_STAGES):
            with pytest.raises(FabricError, match="Failed to commit verified staging identity"):
                MacTartVmDriver(paths=paths).ensure_device(cap_spec)
        fail_completion_commit = False
        clones_at_cap = len([c for c in seen_cmds if c[1] == "clone"])
        with pytest.raises(FabricError, match="unverified staged VMs are already retained"):
            MacTartVmDriver(paths=paths).ensure_device(cap_spec)
        # CR R8 #8: Changing source/runtime MUST NOT bypass `_MAX_RETAINED_UNVERIFIED_STAGES`!
        alt_source_cap_spec = DeviceSpec(
            name="ci-cap-stages",
            platform="macos",
            preset="macos-15-base",
            runtime="macos-15",
            backend=BackendKind.MAC_TART_VM,
        )
        with pytest.raises(FabricError, match="unverified staged VMs are already retained"):
            MacTartVmDriver(paths=paths).ensure_device(alt_source_cap_spec)
        assert len([c for c in seen_cmds if c[1] == "clone"]) == clones_at_cap

    def test_interrupted_publication_resumes_from_journaled_holding_path_without_reclone(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R8 #3: crash after quarantine move resumes publication without a second clone."""
        paths = SimboxPaths(home=tmp_path / "home")
        tart_home = tmp_path / "tart-home"
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            if argv[1] == "clone":
                _write_fake_tart_vm_config(tart_home, argv[3], ecid="interrupted-verified-ecid")
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)

        # Case A: Interrupt process right AFTER Phase 1 moves stage into `.simbox-commit/tx-...`
        # and right BEFORE Phase 3 renames it to `ci-interrupted`!
        def _interrupt_before_final_rename(src: Path, dst: Path) -> bool | None:
            if dst.name == "ci-interrupted":
                raise KeyboardInterrupt("simulated process stop after quarantine move")
            return _deterministic_try_rename_noreplace(src, dst)

        monkeypatch.setattr(mac_tart_vm, "try_rename_noreplace", _interrupt_before_final_rename)
        spec = DeviceSpec(
            name="ci-interrupted",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        driver = MacTartVmDriver(paths=paths)
        with pytest.raises(KeyboardInterrupt, match="simulated process stop"):
            driver.ensure_device(spec)

        stage_name = next(c for c in seen_cmds if c[1] == "clone")[3]
        assert not (tart_home / "vms" / stage_name).exists()
        assert not (tart_home / "vms" / "ci-interrupted").exists()
        journal_path = driver._vm_staging_record_path("ci-interrupted", stage_name)
        assert journal_path.is_file()
        journal_doc = json.loads(journal_path.read_text(encoding="utf-8"))
        assert journal_doc["clone_completed"] is True
        assert journal_doc["commit_scope"] == "tart_home"
        commit_slot = journal_doc["commit_slot"]
        assert isinstance(commit_slot, str) and commit_slot.startswith("tx-")
        holding_dir = tart_home / ".simbox-commit" / commit_slot
        assert holding_dir.is_dir()

        # Fresh `simbox up` process resumes directly from holding_dir with ZERO second clone!
        monkeypatch.setattr(
            mac_tart_vm, "try_rename_noreplace", _deterministic_try_rename_noreplace
        )
        fresh = MacTartVmDriver(paths=paths)
        resumed = fresh.ensure_device(spec)
        assert resumed.ok is True
        assert resumed.data["action"] == "cloned"
        assert resumed.data["recovered_from_staging"] is True
        assert len([c for c in seen_cmds if c[1] == "clone"]) == 1
        assert (tart_home / "vms" / "ci-interrupted").is_dir()
        assert not holding_dir.exists()
        assert not journal_path.exists()
        published_cfg = json.loads(
            (tart_home / "vms" / "ci-interrupted" / "config.json").read_text(encoding="utf-8")
        )
        assert published_cfg["ecid"] == "interrupted-verified-ecid"
        # Subsequent ensure reuses published VM with verified provenance!
        assert MacTartVmDriver(paths=paths).ensure_device(spec).data["action"] == "exists"

        # Case B: Tampering with the quarantined holding directory before retry MUST fail closed!
        def _interrupt_tampered(src: Path, dst: Path) -> bool | None:
            if dst.name == "ci-interrupted-tampered":
                raise KeyboardInterrupt("simulated process stop")
            return _deterministic_try_rename_noreplace(src, dst)

        monkeypatch.setattr(mac_tart_vm, "try_rename_noreplace", _interrupt_tampered)
        spec_tampered = DeviceSpec(
            name="ci-interrupted-tampered",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        with pytest.raises(KeyboardInterrupt):
            driver.ensure_device(spec_tampered)
        tampered_stage = [c for c in seen_cmds if c[1] == "clone"][-1][3]
        t_journal = driver._vm_staging_record_path("ci-interrupted-tampered", tampered_stage)
        t_slot = json.loads(t_journal.read_text(encoding="utf-8"))["commit_slot"]
        t_holding = tart_home / ".simbox-commit" / t_slot
        shutil.rmtree(t_holding)
        t_holding.mkdir(parents=True)
        (t_holding / "disk.img").write_bytes(b"tampered-disk")
        (t_holding / "nvram.bin").write_bytes(b"tampered-nvram")
        (t_holding / "config.json").write_text(
            json.dumps({"ecid": "attacker-tampered-holding-ecid", "hardwareModel": "hwmodel-v1"}),
            encoding="utf-8",
        )

        monkeypatch.setattr(
            mac_tart_vm, "try_rename_noreplace", _deterministic_try_rename_noreplace
        )
        with pytest.raises(FabricError, match="failed identity verification"):
            MacTartVmDriver(paths=paths).ensure_device(spec_tampered)
        assert not (tart_home / "vms" / "ci-interrupted-tampered").exists()

        # Case C (CR R9 #4): Removing `nvram.bin` from a quarantined holding stage MUST block
        # publication and leave the destination absent even though fingerprint files are intact!
        def _interrupt_missing_nvram(src: Path, dst: Path) -> bool | None:
            if dst.name == "ci-missing-nvram":
                raise KeyboardInterrupt("simulated process stop")
            return _deterministic_try_rename_noreplace(src, dst)

        monkeypatch.setattr(mac_tart_vm, "try_rename_noreplace", _interrupt_missing_nvram)
        spec_nvram = DeviceSpec(
            name="ci-missing-nvram",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        with pytest.raises(KeyboardInterrupt):
            driver.ensure_device(spec_nvram)
        nvram_stage = [c for c in seen_cmds if c[1] == "clone"][-1][3]
        nvram_journal = driver._vm_staging_record_path("ci-missing-nvram", nvram_stage)
        nvram_slot = json.loads(nvram_journal.read_text(encoding="utf-8"))["commit_slot"]
        nvram_holding = tart_home / ".simbox-commit" / nvram_slot
        assert (nvram_holding / "nvram.bin").is_file()
        (nvram_holding / "nvram.bin").unlink()

        monkeypatch.setattr(
            mac_tart_vm, "try_rename_noreplace", _deterministic_try_rename_noreplace
        )
        with pytest.raises(FabricError, match="nvram\\.bin"):
            MacTartVmDriver(paths=paths).ensure_device(spec_nvram)
        assert not (tart_home / "vms" / "ci-missing-nvram").exists()
        assert not driver._vm_meta_record_path("ci-missing-nvram").exists()
        assert all(cmd[1] not in ("delete", "rename") for cmd in seen_cmds)

    def test_inaccessible_holding_dir_preserves_journal_and_recovers_when_access_returns(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R9 #3: lstat inspection error on holding slot must NOT prune its recovery journal."""
        paths = SimboxPaths(home=tmp_path / "home")
        tart_home = tmp_path / "tart-home"
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            if argv[1] == "clone":
                _write_fake_tart_vm_config(tart_home, argv[3], ecid="perm-recover-ecid")
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)

        # 1. Quarantine `ci-perm-recover` into `.simbox-commit/tx-...` and interrupt before publish.
        def _interrupt_publish(src: Path, dst: Path) -> bool | None:
            if dst.name == "ci-perm-recover":
                raise KeyboardInterrupt("interrupted before final rename")
            return _deterministic_try_rename_noreplace(src, dst)

        monkeypatch.setattr(mac_tart_vm, "try_rename_noreplace", _interrupt_publish)
        spec_perm = DeviceSpec(
            name="ci-perm-recover",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        driver = MacTartVmDriver(paths=paths)
        with pytest.raises(KeyboardInterrupt):
            driver.ensure_device(spec_perm)

        stage_name = next(c for c in seen_cmds if c[1] == "clone")[3]
        journal_path = driver._vm_staging_record_path("ci-perm-recover", stage_name)
        slot_name = json.loads(journal_path.read_text(encoding="utf-8"))["commit_slot"]
        holding_slot = tart_home / ".simbox-commit" / slot_name
        assert holding_slot.is_dir()

        # 2. Simulate temporary EACCES traversing `.simbox-commit/<slot>` (deterministic even
        #    when tests run as root in containers!).
        monkeypatch.setattr(
            mac_tart_vm, "try_rename_noreplace", _deterministic_try_rename_noreplace
        )
        real_lstat = os.lstat
        block_holding_slot = True

        def _flaky_lstat(
            path: os.PathLike[str] | str, *, dir_fd: int | None = None
        ) -> os.stat_result:
            if block_holding_slot and dir_fd is None and Path(path) == holding_slot:
                raise PermissionError(errno.EACCES, "Permission denied", str(path))
            return real_lstat(path, dir_fd=dir_fd)

        monkeypatch.setattr(mac_tart_vm.os, "lstat", _flaky_lstat)

        # Ensuring an unrelated VM triggers store-wide `_prune_absent_vm_meta()` — it MUST
        # NOT delete `ci-perm-recover`'s recovery journal on EACCES!
        other_res = MacTartVmDriver(paths=paths).ensure_device(
            DeviceSpec(
                name="ci-other-vm",
                platform="macos",
                preset="macos-26-base",
                runtime="macos-26",
                backend=BackendKind.MAC_TART_VM,
            )
        )
        assert other_res.ok is True
        assert journal_path.is_file()

        # Ensuring `ci-perm-recover` while holding_slot is inaccessible MUST fail closed
        # without starting a second clone!
        clones_before_retry = len([c for c in seen_cmds if c[1] == "clone"])
        with pytest.raises(FabricError, match="Unable to inspect quarantined Tart VM slot"):
            MacTartVmDriver(paths=paths).ensure_device(spec_perm)
        assert len([c for c in seen_cmds if c[1] == "clone"]) == clones_before_retry
        assert journal_path.is_file()

        # 3. Once access returns, fresh ensure recovers from holding_slot with ZERO second clone!
        block_holding_slot = False
        recovered = MacTartVmDriver(paths=paths).ensure_device(spec_perm)
        assert recovered.ok is True
        assert recovered.data["action"] == "cloned"
        assert recovered.data["recovered_from_staging"] is True
        assert len([c for c in seen_cmds if c[1] == "clone"]) == clones_before_retry
        assert (tart_home / "vms" / "ci-perm-recover").is_dir()
        assert not holding_slot.exists()
        assert not journal_path.exists()

    @pytest.mark.parametrize("fail_dir_kind", ["dest_staging_dir", "staging_root"])
    def test_journal_dir_fsync_failure_blocks_quarantine_move_and_recovers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail_dir_kind: str
    ) -> None:
        """CR R9 #9 + R10 nit: failed dir fsync on destination or parent journal dir blocks move."""
        paths = SimboxPaths(home=tmp_path / "home")
        tart_home = tmp_path / "tart-home"
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            if argv[1] == "clone":
                _write_fake_tart_vm_config(tart_home, argv[3], ecid="fsync-strict-ecid")
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)

        rename_calls: list[tuple[Path, Path]] = []

        def _spy_rename(src: Path, dst: Path) -> bool | None:
            rename_calls.append((src, dst))
            return _deterministic_try_rename_noreplace(src, dst)

        monkeypatch.setattr(mac_tart_vm, "try_rename_noreplace", _spy_rename)

        driver = MacTartVmDriver(paths=paths)
        target_dir = (
            driver._vm_staging_dir_for("ci-fsync-fail")
            if fail_dir_kind == "dest_staging_dir"
            else driver._vm_staging_dir
        )

        # Track real directory fds opened by `_fsync_dir_strict` and inject `EIO` ONLY when
        # `os.fsync` is called on the exact target directory during commit-slot persistence!
        real_atomic_write_bytes = mac_tart_vm.atomic_write_bytes
        real_os_open = os.open
        real_os_close = os.close
        real_os_fsync = os.fsync
        armed = False
        fd_to_path: dict[int, Path] = {}
        failed_sync_dirs: list[Path] = []

        def _arming_write(path: Path, content: bytes, *, mode: int | None = None) -> None:
            nonlocal armed
            real_atomic_write_bytes(path, content, mode=mode)
            if "staging" in path.parts and b'"commit_slot": "tx-' in content:
                armed = True

        def _tracking_open(path: os.PathLike[str] | str, flags: int, *args: Any, **kw: Any) -> int:
            fd = real_os_open(path, flags, *args, **kw)
            fd_to_path[fd] = Path(path)
            return fd

        def _tracking_close(fd: int) -> None:
            fd_to_path.pop(fd, None)
            real_os_close(fd)

        def _failing_os_fsync(fd: int) -> None:
            nonlocal armed
            opened = fd_to_path.get(fd)
            if armed and opened is not None and opened == target_dir:
                armed = False
                failed_sync_dirs.append(opened)
                raise OSError(errno.EIO, f"simulated dir fsync failure on {opened}")
            real_os_fsync(fd)

        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", _arming_write)
        monkeypatch.setattr(mac_tart_vm.os, "open", _tracking_open)
        monkeypatch.setattr(mac_tart_vm.os, "close", _tracking_close)
        monkeypatch.setattr(mac_tart_vm.os, "fsync", _failing_os_fsync)

        spec = DeviceSpec(
            name="ci-fsync-fail",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        fail_res = driver.ensure_device(spec)
        assert fail_res.ok is False
        assert fail_res.data["action"] == "publish_failed"
        assert fail_res.data["stage_retained"] is True
        assert failed_sync_dirs == [target_dir]
        # Critical invariant: quarantine rename MUST NOT have run when dir fsync failed!
        assert rename_calls == []
        stage_name = str(fail_res.data["staging_name"])
        assert (tart_home / "vms" / stage_name).is_dir()
        assert not (tart_home / "vms" / "ci-fsync-fail").exists()
        assert not driver._vm_meta_record_path("ci-fsync-fail").exists()

        # Once fsync recovers, fresh ensure reuses the unmoved stage with ZERO second clone!
        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", real_atomic_write_bytes)
        monkeypatch.setattr(mac_tart_vm.os, "fsync", real_os_fsync)
        recovered = MacTartVmDriver(paths=paths).ensure_device(spec)
        assert recovered.ok is True
        assert recovered.data["action"] == "cloned"
        assert recovered.data["recovered_from_staging"] is True
        assert len([c for c in seen_cmds if c[1] == "clone"]) == 1
        assert (tart_home / "vms" / "ci-fsync-fail").is_dir()
        assert all(cmd[1] not in ("delete", "rename") for cmd in seen_cmds)

    @pytest.mark.parametrize("sync_target", ["vms_dir", "commit_root"])
    def test_post_publish_dir_fsync_failure_preserves_records_and_recovers_on_retry(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sync_target: str
    ) -> None:
        """CR R10 #1: failed post-rename dir fsync keeps provenance & journal until retry syncs."""
        paths = SimboxPaths(home=tmp_path / "home")
        tart_home = tmp_path / "tart-home"
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            if argv[1] == "clone":
                _write_fake_tart_vm_config(tart_home, argv[3], ecid="post-sync-ecid")
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)

        published_rename_seen = False

        def _spy_rename(src: Path, dst: Path) -> bool | None:
            nonlocal published_rename_seen
            res = _deterministic_try_rename_noreplace(src, dst)
            if res is True and dst.name == "ci-post-sync":
                published_rename_seen = True
            return res

        monkeypatch.setattr(mac_tart_vm, "try_rename_noreplace", _spy_rename)

        expected_dir = (
            (tart_home / "vms").resolve()
            if sync_target == "vms_dir"
            else (tart_home / ".simbox-commit").resolve()
        )
        real_fsync_strict = mac_tart_vm._fsync_dir_strict
        fail_post_publish_sync = True
        synced_post_dirs: list[Path] = []

        def _flaky_strict_sync(directory: Path) -> None:
            resolved = directory.resolve()
            if published_rename_seen:
                synced_post_dirs.append(resolved)
                if fail_post_publish_sync and resolved == expected_dir:
                    raise OSError(errno.EIO, f"simulated post-publish sync failure on {resolved}")
            real_fsync_strict(directory)

        monkeypatch.setattr(mac_tart_vm, "_fsync_dir_strict", _flaky_strict_sync)

        spec = DeviceSpec(
            name="ci-post-sync",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        driver = MacTartVmDriver(paths=paths)
        fail_res = driver.ensure_device(spec)
        assert fail_res.ok is False
        assert fail_res.data["action"] == "publish_sync_failed"
        assert fail_res.data["state"] == "unknown"
        assert fail_res.data["lifecycle_transition"] == "unconfirmed"
        assert fail_res.data["stage_retained"] is True
        stage_name = str(fail_res.data["staging_name"])
        journal_path = driver._vm_staging_record_path("ci-post-sync", stage_name)
        meta_path = driver._vm_meta_record_path("ci-post-sync")
        assert journal_path.is_file()
        assert meta_path.is_file()
        assert expected_dir in synced_post_dirs

        # Pre-existing unrelated VM triggers store-wide `_prune_absent_vm_meta()` while EIO is
        # still active — MUST keep BOTH `ci-post-sync` records intact!
        _write_fake_tart_vm_config(tart_home, "ci-unrelated-existing")
        other_res = MacTartVmDriver(paths=paths).ensure_device(
            DeviceSpec(
                name="ci-unrelated-existing",
                platform="macos",
                preset="macos-26-base",
                backend=BackendKind.MAC_TART_VM,
            )
        )
        assert other_res.ok is True
        assert journal_path.is_file()
        assert meta_path.is_file()

        # While sync EIO persists, retrying `ci-post-sync` fails closed without retiring journal!
        with pytest.raises(FabricError, match="Failed to sync Tart VM storage directory"):
            MacTartVmDriver(paths=paths).ensure_device(spec)
        assert journal_path.is_file()
        assert meta_path.is_file()

        # Once sync recovers, fresh driver syncs dirs, retires journal, and reuses VM (0 re-clone)!
        fail_post_publish_sync = False
        clones_before = len([c for c in seen_cmds if c[1] == "clone"])
        recovered = MacTartVmDriver(paths=paths).ensure_device(spec)
        assert recovered.ok is True
        assert recovered.data["action"] == "exists"
        assert recovered.data["recorded_source"] == "macos-26-base"
        assert len([c for c in seen_cmds if c[1] == "clone"]) == clones_before
        assert not journal_path.exists()
        assert meta_path.is_file()

    def test_post_publish_inspection_error_preserves_records_vs_missing_clears(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R10 #2: transient EIO keeps provenance & journal; confirmed missing file clears."""
        paths = SimboxPaths(home=tmp_path / "home")
        tart_home = tmp_path / "tart-home"
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            if argv[1] == "clone":
                _write_fake_tart_vm_config(tart_home, argv[3], ecid="post-verify-ecid")
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)

        # Part 1: Transient EIO on `ci-eio/nvram.bin` during Phase 4 post-publish check!
        eio_nvram = tart_home / "vms" / "ci-eio" / "nvram.bin"
        real_lstat = os.lstat
        inject_eio = True

        def _eio_lstat(
            path: os.PathLike[str] | str, *, dir_fd: int | None = None
        ) -> os.stat_result:
            if inject_eio and dir_fd is None and Path(path) == eio_nvram:
                raise OSError(errno.EIO, "transient I/O error inspecting nvram.bin", str(path))
            return real_lstat(path, dir_fd=dir_fd)

        monkeypatch.setattr(mac_tart_vm.os, "lstat", _eio_lstat)

        spec_eio = DeviceSpec(
            name="ci-eio",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        driver = MacTartVmDriver(paths=paths)
        eio_res = driver.ensure_device(spec_eio)
        assert eio_res.ok is False
        assert eio_res.data["action"] == "publish_verification_failed"
        assert eio_res.data["state"] == "unknown"
        assert eio_res.data["lifecycle_transition"] == "unconfirmed"
        assert eio_res.data["stage_retained"] is True
        eio_stage = str(eio_res.data["staging_name"])
        eio_journal = driver._vm_staging_record_path("ci-eio", eio_stage)
        eio_meta = driver._vm_meta_record_path("ci-eio")
        assert eio_journal.is_file()
        assert eio_meta.is_file()

        # While EIO persists, retry fails closed WITHOUT deleting provenance or journal!
        with pytest.raises(FabricError, match="Unable to inspect published Tart VM"):
            MacTartVmDriver(paths=paths).ensure_device(spec_eio)
        assert eio_journal.is_file()
        assert eio_meta.is_file()

        # A replaced disk cannot satisfy a pending publication, even without a runtime.
        inject_eio = False
        without_runtime = DeviceSpec(
            name=spec_eio.name,
            platform="macos",
            preset=spec_eio.preset,
            backend=BackendKind.MAC_TART_VM,
        )
        disk = eio_nvram.with_name("disk.img")
        original = disk.rename(tmp_path / "original-disk")
        disk.write_bytes(b"replacement")
        with pytest.raises(FabricError, match="pending publication"):
            MacTartVmDriver(paths=paths).ensure_device(without_runtime)
        assert disk.read_bytes() == b"replacement"
        assert eio_journal.is_file() and eio_meta.is_file()
        original.replace(disk)

        # After restoring the original disk, the retry can finish without another clone.
        clones_before_retry = len([c for c in seen_cmds if c[1] == "clone"])
        reused = MacTartVmDriver(paths=paths).ensure_device(spec_eio)
        assert reused.ok is True
        assert reused.data["action"] == "exists"
        assert reused.data["recorded_source"] == "macos-26-base"
        assert len([c for c in seen_cmds if c[1] == "clone"]) == clones_before_retry
        assert not eio_journal.exists()
        assert eio_meta.is_file()

        # Part 2 (Inverse): CONFIRMED missing `nvram.bin` post-publish MUST clear provenance!
        def _delete_nvram_on_publish(src: Path, dst: Path) -> bool | None:
            res = _deterministic_try_rename_noreplace(src, dst)
            if res is True and dst.name == "ci-missing-post":
                (dst / "nvram.bin").unlink()
            return res

        monkeypatch.setattr(mac_tart_vm, "try_rename_noreplace", _delete_nvram_on_publish)
        spec_missing = DeviceSpec(
            name="ci-missing-post",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        miss_res = driver.ensure_device(spec_missing)
        assert miss_res.ok is False
        assert miss_res.data["action"] == "publish_identity_mismatch"
        assert miss_res.data["state"] == "unknown"
        assert miss_res.data["lifecycle_transition"] == "unconfirmed"
        assert not driver._vm_meta_record_path("ci-missing-post").exists()
        assert not driver._vm_staging_record_path(
            "ci-missing-post", str(miss_res.data["staging_name"])
        ).exists()

    def test_holding_root_reuse_syncs_parent_before_quarantine_move(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R11 #1: reusing an existing holding root still syncs its parent before move."""
        paths = SimboxPaths(home=tmp_path / "home")
        tart_home = tmp_path / "tart-home"
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            if argv[1] == "clone":
                _write_fake_tart_vm_config(tart_home, argv[3], ecid="holding-parent-ecid")
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)

        rename_calls: list[tuple[Path, Path]] = []

        def _spy_rename(src: Path, dst: Path) -> bool | None:
            rename_calls.append((src, dst))
            return _deterministic_try_rename_noreplace(src, dst)

        monkeypatch.setattr(mac_tart_vm, "try_rename_noreplace", _spy_rename)

        resolved_tart_home = tart_home.resolve()
        real_fsync_strict = mac_tart_vm._fsync_dir_strict
        fail_parent_sync = True
        parent_sync_attempts = 0

        def _flaky_parent_sync(directory: Path) -> None:
            nonlocal parent_sync_attempts
            if directory.resolve() == resolved_tart_home:
                parent_sync_attempts += 1
                if fail_parent_sync:
                    raise OSError(errno.EIO, "simulated tart_home parent sync failure")
            real_fsync_strict(directory)

        monkeypatch.setattr(mac_tart_vm, "_fsync_dir_strict", _flaky_parent_sync)

        spec = DeviceSpec(
            name="ci-reuse-root",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        driver = MacTartVmDriver(paths=paths)

        # Attempt 1: `mkdir` creates `.simbox-commit`, parent sync fails -> no move, state=absent!
        fail1 = driver.ensure_device(spec)
        assert fail1.ok is False
        assert fail1.data["action"] == "publish_failed"
        assert fail1.data["state"] == "absent"
        assert fail1.data["lifecycle_transition"] == "noop"
        assert rename_calls == []
        assert (tart_home / ".simbox-commit").is_dir()
        assert parent_sync_attempts == 1

        # Attempt 2: `.simbox-commit` ALREADY exists (reused!), parent sync STILL fails ->
        # MUST still sync parent and block quarantine move without cloning again!
        fail2 = MacTartVmDriver(paths=paths).ensure_device(spec)
        assert fail2.ok is False
        assert fail2.data["action"] == "publish_failed"
        assert fail2.data["state"] == "absent"
        assert rename_calls == []
        assert parent_sync_attempts == 2
        assert len([c for c in seen_cmds if c[1] == "clone"]) == 1

        # Attempt 3: parent sync recovers -> reused holding root syncs parent & publishes cleanly!
        fail_parent_sync = False
        ok_res = MacTartVmDriver(paths=paths).ensure_device(spec)
        assert ok_res.ok is True
        assert ok_res.data["action"] == "cloned"
        assert ok_res.data["recovered_from_staging"] is True
        assert parent_sync_attempts == 3
        assert len([c for c in seen_cmds if c[1] == "clone"]) == 1
        assert (tart_home / "vms" / "ci-reuse-root").is_dir()

    def test_on_disk_public_stage_missing_nvram_absent_from_tart_list_reports_missing_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R10 #3: Tart 2.24.0 omits VMs missing nvram.bin from list; report missing file."""
        paths = SimboxPaths(home=tmp_path / "home")
        tart_home = tmp_path / "tart-home"
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                # Simulate real Tart 2.24.0 `VMStorageLocal`: only VMs with config, disk, AND
                # nvram.bin appear in `tart list --source local --format json`.
                vms = [
                    entry
                    for entry in _list_fake_tart_vms(tart_home)
                    if all(
                        (tart_home / "vms" / entry["Name"] / f).is_file()
                        for f in ("config.json", "disk.img", "nvram.bin")
                    )
                ]
                return _completed(argv, stdout=_tart_list_payload(vms))
            if argv[1] == "clone":
                _write_fake_tart_vm_config(tart_home, argv[3], ecid="pub-nvram-ecid")
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        real_atomic_write_bytes = mac_tart_vm.atomic_write_bytes
        fail_final_meta = True

        def _flaky_meta(path: Path, content: bytes, *, mode: int | None = None) -> None:
            if fail_final_meta and "tart-vm-meta" in path.parts and "staging" not in path.parts:
                raise OSError(errno.ENOSPC, "No space left on device")
            real_atomic_write_bytes(path, content, mode=mode)

        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", _flaky_meta)

        spec = DeviceSpec(
            name="ci-pub-nvram",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        driver = MacTartVmDriver(paths=paths)
        with pytest.raises(FabricError, match="Preserved staged clone"):
            driver.ensure_device(spec)

        stage_name = next(c for c in seen_cmds if c[1] == "clone")[3]
        # Remove `nvram.bin` from the public staged VM: now Tart 2.24.0 omits it from `tart list`,
        # while the directory still exists on disk!
        (tart_home / "vms" / stage_name / "nvram.bin").unlink()

        fail_final_meta = False
        with pytest.raises(FabricError, match=r"incomplete.*nvram\.bin"):
            MacTartVmDriver(paths=paths).ensure_device(spec)
        assert not (tart_home / "vms" / "ci-pub-nvram").exists()
        assert len([c for c in seen_cmds if c[1] == "clone"]) == 1

    def test_corrupt_staging_journal_for_one_vm_never_blocks_unrelated_vm(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R7 #2: destination-scoped staging lookup isolates damaged journals per VM."""
        paths = SimboxPaths(home=tmp_path / "home")
        tart_home = tmp_path / "tart-home"
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            if argv[1] == "clone":
                _write_fake_tart_vm_config(tart_home, argv[3])
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths)

        # Create a damaged staging journal for `vm-alpha` alongside its staged VM on disk.
        alpha_stage = "simbox-stage-deadbeef00000001"
        _write_fake_tart_vm_config(tart_home, alpha_stage, ecid="alpha-stage-ecid")
        alpha_journal = driver._vm_staging_record_path("vm-alpha", alpha_stage)
        alpha_journal.parent.mkdir(parents=True, exist_ok=True)
        alpha_journal.write_text("{corrupt json", encoding="utf-8")

        # CR R8 #4: Deeply nested JSON (fits within 16 KiB limit, triggers RecursionError in
        # CPython `_json.c`) for `vm-deep` MUST be skipped during store-wide pruning without
        # blocking unrelated VMs, while failing closed as FabricError for `vm-deep`!
        # Deterministically inject RecursionError for `deep_json` regardless of host Python's
        # compiled C recursion limit so the handler is always exercised.
        deep_stage = "simbox-stage-deadbeef00000002"
        _write_fake_tart_vm_config(tart_home, deep_stage, ecid="deep-stage-ecid")
        deep_journal = driver._vm_staging_record_path("vm-deep", deep_stage)
        deep_journal.parent.mkdir(parents=True, exist_ok=True)
        deep_json = "[" * 4000 + "]" * 4000
        deep_journal.write_text(deep_json, encoding="utf-8")

        real_strict_json_loads = mac_tart_vm.strict_json_loads
        recursion_triggers = 0

        def _deep_json_loads(raw_text: str) -> Any:
            nonlocal recursion_triggers
            if raw_text == deep_json:
                recursion_triggers += 1
                raise RecursionError("maximum recursion depth exceeded while decoding JSON")
            return real_strict_json_loads(raw_text)

        monkeypatch.setattr(mac_tart_vm, "strict_json_loads", _deep_json_loads)

        # Also verify sibling parsers translate RecursionError cleanly instead of leaking it!
        with pytest.raises(FabricError, match="Malformed JSON"):
            parse_tart_list_json(deep_json)
        assert recursion_triggers == 1

        # Also plant a symlinked staging subdir for `vm-gamma` to confirm sibling isolation.
        gamma_dir = driver._vm_staging_dir_for("vm-gamma")
        outside = tmp_path / "outside-stage-dir"
        outside.mkdir()
        gamma_dir.symlink_to(outside)

        # Ensuring unrelated `vm-beta` MUST succeed without touching alpha/deep journals or stages!
        beta_res = driver.ensure_device(
            DeviceSpec(
                name="vm-beta",
                platform="macos",
                preset="macos-26-base",
                runtime="macos-26",
                backend=BackendKind.MAC_TART_VM,
            )
        )
        assert beta_res.ok is True
        assert beta_res.data["action"] == "cloned"
        assert (tart_home / "vms" / "vm-beta").is_dir()
        assert alpha_journal.is_file()
        assert (tart_home / "vms" / alpha_stage).is_dir()
        assert deep_journal.is_file()
        assert (tart_home / "vms" / deep_stage).is_dir()
        assert recursion_triggers == 2

        # Ensuring `vm-alpha` MUST still fail closed without discarding `alpha_stage`!
        with pytest.raises(FabricError, match="Corrupt Tart VM staging record"):
            driver.ensure_device(
                DeviceSpec(
                    name="vm-alpha",
                    platform="macos",
                    preset="macos-26-base",
                    runtime="macos-26",
                    backend=BackendKind.MAC_TART_VM,
                )
            )
        assert alpha_journal.is_file()
        assert (tart_home / "vms" / alpha_stage).is_dir()

        # Ensuring `vm-deep` MUST fail closed with FabricError (NOT raw RecursionError)!
        with pytest.raises(FabricError, match="Corrupt Tart VM staging record"):
            driver.ensure_device(
                DeviceSpec(
                    name="vm-deep",
                    platform="macos",
                    preset="macos-26-base",
                    runtime="macos-26",
                    backend=BackendKind.MAC_TART_VM,
                )
            )
        assert deep_journal.is_file()
        assert (tart_home / "vms" / deep_stage).is_dir()
        assert recursion_triggers >= 3

        # Ensuring `vm-gamma` MUST still fail closed on its symlinked staging dir!
        with pytest.raises(FabricError, match="Refusing symlinked"):
            driver.ensure_device(
                DeviceSpec(
                    name="vm-gamma",
                    platform="macos",
                    preset="macos-26-base",
                    runtime="macos-26",
                    backend=BackendKind.MAC_TART_VM,
                )
            )

    def test_replaced_staged_vm_during_publish_is_rejected_without_creating_target(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R7 #3: replacing the stage between identity check and rename never publishes it."""
        paths = SimboxPaths(home=tmp_path / "home")
        tart_home = tmp_path / "tart-home"
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            if argv[1] == "clone":
                _write_fake_tart_vm_config(tart_home, argv[3], ecid="original-verified-ecid")
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        real_atomic_write_bytes = mac_tart_vm.atomic_write_bytes
        fail_final_meta_write = True

        def _flaky_meta(path: Path, content: bytes, *, mode: int | None = None) -> None:
            if (
                fail_final_meta_write
                and "tart-vm-meta" in path.parts
                and "staging" not in path.parts
            ):
                raise OSError(errno.ENOSPC, "No space left on device")
            real_atomic_write_bytes(path, content, mode=mode)

        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", _flaky_meta)

        driver = MacTartVmDriver(paths=paths)
        spec = DeviceSpec(
            name="ci-swap-race",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        with pytest.raises(FabricError, match="Preserved staged clone"):
            driver.ensure_device(spec)
        stage_name = next(c for c in seen_cmds if c[1] == "clone")[3]

        # On retry: retry check passes AND final metadata is written, THEN an external process
        # replaces `$TART_HOME/vms/<stage_name>` right before Phase 1 quarantine rename!
        fail_final_meta_write = False
        swapped = False

        def _swap_stage_before_quarantine(src: Path, dst: Path) -> bool | None:
            nonlocal swapped
            if not swapped and src.name == stage_name:
                swapped = True
                shutil.rmtree(src)
                _write_fake_tart_vm_config(
                    tart_home,
                    stage_name,
                    ecid="external-replacement-right-before-rename",
                )
            return _deterministic_try_rename_noreplace(src, dst)

        monkeypatch.setattr(mac_tart_vm, "try_rename_noreplace", _swap_stage_before_quarantine)
        retry_res = MacTartVmDriver(paths=paths).ensure_device(spec)
        assert swapped is True
        assert retry_res.ok is False
        assert retry_res.data["action"] == "stage_identity_mismatch"
        assert retry_res.data["stage_retained"] is True
        # Target clean name MUST NEVER have been created, and provenance MUST be absent!
        assert not (tart_home / "vms" / "ci-swap-race").exists()
        assert not driver._vm_meta_record_path("ci-swap-race").exists()
        # External replacement was non-destructively restored at stage_name!
        restored_cfg = json.loads(
            (tart_home / "vms" / stage_name / "config.json").read_text(encoding="utf-8")
        )
        assert restored_cfg["ecid"] == "external-replacement-right-before-rename"
        # Subsequent retry continues to fail closed against the replaced stage!
        monkeypatch.setattr(
            mac_tart_vm, "try_rename_noreplace", _deterministic_try_rename_noreplace
        )
        with pytest.raises(FabricError, match="failed identity verification"):
            MacTartVmDriver(paths=paths).ensure_device(spec)

        # Belt-and-suspenders Phase 4 check: if a directory were swapped inside the final
        # commit rename itself, post-publish verification clears provenance and returns ok=False.
        spec_phase4 = DeviceSpec(
            name="ci-phase4-swap",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )

        def _swap_inside_final_commit(src: Path, dst: Path) -> bool | None:
            res_rename = _deterministic_try_rename_noreplace(src, dst)
            if res_rename is True and dst.name == "ci-phase4-swap":
                shutil.rmtree(dst)
                _write_fake_tart_vm_config(tart_home, "ci-phase4-swap", ecid="phase4-tampered-ecid")
            return res_rename

        monkeypatch.setattr(mac_tart_vm, "try_rename_noreplace", _swap_inside_final_commit)
        p4_res = MacTartVmDriver(paths=paths).ensure_device(spec_phase4)
        assert p4_res.ok is False
        assert p4_res.data["action"] == "publish_identity_mismatch"
        assert not driver._vm_meta_record_path("ci-phase4-swap").exists()
        assert all(cmd[1] not in ("delete", "rename") for cmd in seen_cmds)

    def test_native_try_rename_noreplace_directory_contract(self, tmp_path: Path) -> None:
        """CR R7 #5: verify the real native no-replace rename primitive on directories."""
        src_dir = tmp_path / "stage-vm"
        dst_dir = tmp_path / "target-vm"
        src_dir.mkdir()
        disk = src_dir / "disk.img"
        disk.write_bytes(b"native-disk")
        src_dir_ino = os.lstat(src_dir).st_ino
        disk_ino = os.lstat(disk).st_ino

        moved = core_fs.try_rename_noreplace(src_dir, dst_dir)
        if moved is None:
            pytest.skip("Host filesystem does not support native atomic no-replace rename")
        assert moved is True
        assert not src_dir.exists()
        assert os.lstat(dst_dir).st_ino == src_dir_ino
        assert os.lstat(dst_dir / "disk.img").st_ino == disk_ino

        # Occupied destination MUST return False without overwriting or deleting either dir!
        second_src = tmp_path / "second-stage-vm"
        second_src.mkdir()
        (second_src / "disk.img").write_bytes(b"second-disk")
        collision = core_fs.try_rename_noreplace(second_src, dst_dir)
        assert collision is False
        assert (second_src / "disk.img").read_bytes() == b"second-disk"
        assert (dst_dir / "disk.img").read_bytes() == b"native-disk"

    def test_invalid_tart_home_symlink_loop_fails_closed_before_subprocess(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R6 #4 + R7 #1: invalid TART_HOME (loop, bad ~user, file) fails before tart runs."""
        paths = SimboxPaths(home=tmp_path / "home")
        loop_a = tmp_path / "tart-loop-a"
        loop_b = tmp_path / "tart-loop-b"
        loop_a.symlink_to(loop_b)
        loop_b.symlink_to(loop_a)

        tart_cmds: list[list[str]] = []

        def _spy_run(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            sys_res = _sysctl_response(argv)
            if sys_res is not None:
                return sys_res
            tart_cmds.append(list(argv))
            if argv[1] == "list":
                child_env = kw.get("env")
                assert isinstance(child_env, dict) and "TART_HOME" in child_env
                return _completed(
                    argv,
                    stdout=_tart_list_payload(_list_fake_tart_vms(Path(child_env["TART_HOME"]))),
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _spy_run)
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: {
                "sysctl": "/usr/sbin/sysctl",
                "tart": "/opt/homebrew/bin/tart",
            }.get(name),
        )

        # 1. Symlink loop via TART_HOME env var fails closed with FabricError naming TART_HOME
        #    and ZERO tart subprocesses started.
        monkeypatch.setenv("TART_HOME", str(loop_a))
        env_driver = MacTartVmDriver(paths=paths)
        with pytest.raises(FabricError, match="TART_HOME"):
            env_driver.list_devices()
        assert tart_cmds == []

        with pytest.raises(FabricError, match="TART_HOME"):
            env_driver.ensure_device(
                DeviceSpec(
                    name="ci-loop",
                    platform="macos",
                    preset="macos-26-base",
                    runtime="macos-26",
                    backend=BackendKind.MAC_TART_VM,
                )
            )
        assert tart_cmds == []

        # 2. Explicit `tart_home=loop_a` behaves identically; `probe_capabilities()` reports
        #    OFFLINE (no steps/platforms) with TART_HOME warnings instead of crashing!
        explicit_driver = MacTartVmDriver(paths=paths, tart_home=loop_a)
        with pytest.raises(FabricError, match="TART_HOME"):
            explicit_driver.list_devices()
        assert tart_cmds == []

        monkeypatch.setattr(mac_tart_vm.sys, "platform", "darwin")
        monkeypatch.setattr(mac_tart_vm, "normalize_host_arch", lambda: "arm64")
        manifest = explicit_driver.probe_capabilities()
        assert manifest.status is NodeStatus.OFFLINE
        assert manifest.supported_steps == ()
        assert manifest.supported_platforms == ()
        assert any("TART_HOME" in w for w in manifest.warnings)
        assert tart_cmds == []

        # 2b. CR R7 #1 + R8 #10: Unknown `~user` home expansion failure (`RuntimeError` from
        #     expanduser) MUST be translated into FabricError naming TART_HOME and yield an OFFLINE
        #     manifest with a TART_HOME warning in `probe_capabilities()`, with ZERO tart commands!
        #     Stub ONLY the failed named-home lookup deterministically (never querying host
        #     `/etc/passwd`), keeping real expansion active for valid paths.
        bad_tilde = "~missing-tart-user/tart"
        real_expanduser = Path.expanduser

        def _stub_expanduser(path_self: Path) -> Path:
            if str(path_self) == bad_tilde:
                raise RuntimeError("Could not determine home directory.")
            return real_expanduser(path_self)

        monkeypatch.setattr(Path, "expanduser", _stub_expanduser)
        monkeypatch.setenv("TART_HOME", bad_tilde)
        bad_tilde_env_driver = MacTartVmDriver(paths=paths)
        with pytest.raises(FabricError, match="TART_HOME"):
            bad_tilde_env_driver.list_devices()
        with pytest.raises(FabricError, match="TART_HOME"):
            bad_tilde_env_driver.ensure_device(
                DeviceSpec(
                    name="ci-bad-tilde",
                    platform="macos",
                    preset="macos-26-base",
                    runtime="macos-26",
                    backend=BackendKind.MAC_TART_VM,
                )
            )
        tilde_manifest = bad_tilde_env_driver.probe_capabilities()
        assert tilde_manifest.status is NodeStatus.OFFLINE
        assert tilde_manifest.supported_steps == ()
        assert any("TART_HOME" in w for w in tilde_manifest.warnings)
        assert tart_cmds == []

        bad_tilde_explicit = MacTartVmDriver(paths=paths, tart_home=Path(bad_tilde))
        with pytest.raises(FabricError, match="TART_HOME"):
            bad_tilde_explicit.list_devices()
        explicit_tilde_manifest = bad_tilde_explicit.probe_capabilities()
        assert explicit_tilde_manifest.status is NodeStatus.OFFLINE
        assert any("TART_HOME" in w for w in explicit_tilde_manifest.warnings)
        assert tart_cmds == []

        # Valid `~` expansion control (isolated via HOME) still works via real expanduser!
        fake_home = tmp_path / "isolated-home"
        (fake_home / "custom-tart" / "vms").mkdir(parents=True)
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("TART_HOME", "~/custom-tart")
        assert (
            MacTartVmDriver(paths=paths)._resolved_tart_home()
            == (fake_home / "custom-tart").resolve()
        )

        # 2c. Regular file (non-directory) TART_HOME fails closed before starting tart.
        regular_file = tmp_path / "tart-home-is-a-file"
        regular_file.write_text("not a dir", encoding="utf-8")
        file_driver = MacTartVmDriver(paths=paths, tart_home=regular_file)
        with pytest.raises(FabricError, match="TART_HOME"):
            file_driver.list_devices()
        assert tart_cmds == []

        # 3. Valid symlink to a real Tart store resolves consistently for subprocesses & provenance!
        real_store = tmp_path / "real-tart-store"
        (real_store / "vms").mkdir(parents=True)
        _write_fake_tart_vm_config(real_store, "macos-26-linked")
        valid_link = tmp_path / "tart-store-link"
        valid_link.symlink_to(real_store)

        seen_resolved_envs: list[str] = []

        def _capture_run(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            child_env = kw.get("env")
            assert isinstance(child_env, dict) and "TART_HOME" in child_env
            seen_resolved_envs.append(child_env["TART_HOME"])
            return _completed(
                argv,
                stdout=_tart_list_payload(_list_fake_tart_vms(Path(child_env["TART_HOME"]))),
            )

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _capture_run)
        linked_driver = MacTartVmDriver(paths=paths, tart_home=valid_link)
        listed = linked_driver.list_devices()
        assert [vm["name"] for vm in listed] == ["macos-26-linked"]
        assert seen_resolved_envs == [str(real_store.resolve())]
        assert (
            linked_driver._tart_store_key()
            == MacTartVmDriver(paths=paths, tart_home=real_store)._tart_store_key()
        )

    def test_ensure_device_oci_clone_enforces_disk_space_guard_on_staging_cache_and_vms(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R3 #6 + R4 #3: OCI clones guard free space on tmp staging, cache, and vms."""
        paths = SimboxPaths(home=tmp_path / "home")
        tart_home = tmp_path / "tart-home"
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        clone_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            if argv[1] == "clone":
                clone_cmds.append(list(argv))
                _write_fake_tart_vm_config(tart_home, argv[3])
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, min_oci_clone_free_gb=20.0)
        oci_spec = DeviceSpec(
            name="macos-26-oci",
            platform="macos",
            preset="ghcr.io/cirruslabs/macos-tahoe-base:latest",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )

        low_disk = _FakeDiskUsage(
            total=100 * 1024**3,
            used=95 * 1024**3,
            free=5 * 1024**3,
        )
        # 1. Low space ONLY on $TART_HOME/tmp staging volume rejects OCI clone before download!
        monkeypatch.setattr(
            core_fs.shutil,
            "disk_usage",
            lambda p: low_disk if Path(p).name == "tmp" else _PLENTY_DISK_USAGE,
        )
        low_tmp_res = driver.ensure_device(oci_spec)
        assert low_tmp_res.ok is False
        assert low_tmp_res.data["action"] == "insufficient_disk_space"
        assert "Insufficient free disk space" in low_tmp_res.detail
        assert clone_cmds == []

        # 2. Low space on cache volume rejects OCI clone before invoking `tart clone`.
        monkeypatch.setattr(
            core_fs.shutil,
            "disk_usage",
            lambda p: low_disk if Path(p).name == "cache" else _PLENTY_DISK_USAGE,
        )
        low_cache_res = driver.ensure_device(oci_spec)
        assert low_cache_res.ok is False
        assert low_cache_res.data["action"] == "insufficient_disk_space"
        assert "TART_HOME" in low_cache_res.detail
        assert clone_cmds == []

        # 3. Plenty on tmp & cache, low space on vms destination ALSO rejects OCI clone!
        monkeypatch.setattr(
            core_fs.shutil,
            "disk_usage",
            lambda p: low_disk if Path(p).name == "vms" else _PLENTY_DISK_USAGE,
        )
        low_vms_res = driver.ensure_device(oci_spec)
        assert low_vms_res.ok is False
        assert low_vms_res.data["action"] == "insufficient_disk_space"
        assert clone_cmds == []

        # 4. Broken symlink at cache OR tart_home fails closed before invoking `tart clone`.
        broken_tart_home = tmp_path / "broken-tart-home"
        broken_tart_home.mkdir()
        (broken_tart_home / "cache").symlink_to(tmp_path / "does-not-exist-volume")
        driver_broken = MacTartVmDriver(paths=paths, tart_home=broken_tart_home)
        broken_res = driver_broken.ensure_device(oci_spec)
        assert broken_res.ok is False
        assert broken_res.data["action"] == "disk_space_check_failed"
        assert "broken symlink" in broken_res.detail
        assert clone_cmds == []

        broken_root = tmp_path / "broken-tart-root-link"
        broken_root.symlink_to(tmp_path / "missing-root-volume")
        driver_broken_root = MacTartVmDriver(paths=paths, tart_home=broken_root)
        broken_root_res = driver_broken_root.ensure_device(oci_spec)
        assert broken_root_res.ok is False
        assert broken_root_res.data["action"] == "disk_space_check_failed"
        assert clone_cmds == []

        # 5. Once space is sufficient, OCI clone succeeds; reusing an existing VM succeeds
        #    even if disk space later drops below the OCI clone guard!
        monkeypatch.setattr(core_fs.shutil, "disk_usage", lambda _p: _PLENTY_DISK_USAGE)
        ok_res = driver.ensure_device(oci_spec)
        assert ok_res.ok is True
        assert ok_res.data["action"] == "cloned"
        assert len(clone_cmds) == 1

        monkeypatch.setattr(core_fs.shutil, "disk_usage", lambda _p: low_disk)
        reuse_res = driver.ensure_device(oci_spec)
        assert reuse_res.ok is True
        assert reuse_res.data["action"] == "exists"
        assert len(clone_cmds) == 1

        # 6. Patch-version & final-segment OCI ref consistency with extract_tart_source_runtimes:
        #    registry/org path "macos-26-team" must NOT satisfy macos-26 for a macos-15.7.1 image!
        monkeypatch.setattr(core_fs.shutil, "disk_usage", lambda _p: _PLENTY_DISK_USAGE)
        with pytest.raises(FabricError, match="does not match Tart clone source"):
            driver.ensure_device(
                DeviceSpec(
                    name="patch-mismatch",
                    platform="macos",
                    preset="ghcr.io/macos-26-team/macos-15.7.1-base:latest",
                    runtime="macos-26",
                    backend=BackendKind.MAC_TART_VM,
                )
            )
        patch_ok = driver.ensure_device(
            DeviceSpec(
                name="patch-ok",
                platform="macos",
                preset="ghcr.io/macos-26-team/macos-15.7.1-base:latest",
                runtime="macos-15.7.1",
                backend=BackendKind.MAC_TART_VM,
            )
        )
        assert patch_ok.ok is True
        assert "macos-15.7.1" in patch_ok.data["verified_runtimes"]
        assert "macos-26" not in patch_ok.data["verified_runtimes"]

    def test_bounded_json_publication_rejects_oversized_payload_preserving_previous_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R3 body 1058-1059: oversized ledger/record rejected BEFORE clobbering disk."""
        paths = SimboxPaths(home=tmp_path / "home")
        driver = MacTartVmDriver(paths=paths)

        # 1. Seed a valid SLA ledger, then attempt an oversized write -> old file preserved!
        valid_res = {
            "vm-ok": {
                "vm_name": "vm-ok",
                "pid": os.getpid(),
                "token": "valid-tok",
                "acquired_at": time.time(),
                "expires_at": time.time() + 120.0,
            }
        }
        driver._save_sla_ledger(valid_res)
        before_bytes = (paths.home / "fabric" / "tart-sla.json").read_bytes()

        oversized_sla = {
            f"vm-{i:04d}": {
                "vm_name": f"vm-{i:04d}",
                "pid": os.getpid(),
                "token": "x" * 200,
                "acquired_at": 1.0,
                "expires_at": 2.0,
            }
            for i in range(1200)
        }
        with pytest.raises(FabricError, match="exceeds maximum limit"):
            driver._save_sla_ledger(oversized_sla)
        assert (paths.home / "fabric" / "tart-sla.json").read_bytes() == before_bytes

        # 2. Store-scoped per-VM metadata record size check preserves previous valid record.
        tart_home = tmp_path / "tart-home"
        _write_fake_tart_vm_config(tart_home, "vm-meta-ok")
        ident = driver._read_tart_vm_instance_identity("vm-meta-ok")
        assert ident is not None
        valid_meta = {
            "schema_version": 3,
            "vm_name": "vm-meta-ok",
            "tart_home": str(tart_home.resolve()),
            "source": "macos-26-base",
            "verified_runtimes": ["macos", "macos-26-base", "macos-26"],
            "instance_identity": ident,
            "cloned_at": "2026-01-01T00:00:00Z",
        }
        driver._save_vm_meta_record("vm-meta-ok", valid_meta)
        meta_file = driver._vm_meta_record_path("vm-meta-ok")
        meta_before = meta_file.read_bytes()

        oversized_meta = dict(valid_meta)
        oversized_meta["verified_runtimes"] = [f"rt-{i:05d}" for i in range(2000)]
        with pytest.raises(FabricError, match="exceeds maximum limit"):
            driver._save_vm_meta_record("vm-meta-ok", oversized_meta)
        assert meta_file.read_bytes() == meta_before

        # 3. Pre-clone capacity check fails BEFORE invoking `tart clone`!
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        clone_called = False

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal clone_called
            if argv[1] == "list":
                return _completed(argv, stdout="[]")
            if argv[1] == "clone":
                clone_called = True
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        monkeypatch.setattr(mac_tart_vm, "_MAX_VM_META_RECORD_BYTES", 64)
        with pytest.raises(FabricError, match="exceeds maximum limit"):
            driver.ensure_device(
                DeviceSpec(
                    name="vm-cap-fail",
                    platform="macos",
                    preset="macos-26-base",
                    runtime="macos-26",
                    backend=BackendKind.MAC_TART_VM,
                )
            )
        assert clone_called is False

    def test_ensure_device_serializes_concurrent_clones_with_ensure_lock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R2 test 1075: verify lock held in both list & clone via deterministic events."""
        paths = SimboxPaths(home=tmp_path / "home")
        tart_home = tmp_path / "tart-home"
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        clone_started = threading.Event()
        second_blocked_on_lock = threading.Event()
        allow_clone_finish = threading.Event()
        clone_count = 0
        list_lock_verified_count = 0
        clone_lock_verified = False
        publish_lock_verified = False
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

        real_try_rename = mac_tart_vm.try_rename_noreplace

        def _spy_publish(src: Path, dst: Path) -> bool | None:
            nonlocal publish_lock_verified
            _assert_ensure_lock_held()
            publish_lock_verified = True
            return real_try_rename(src, dst)

        monkeypatch.setattr(mac_tart_vm, "try_rename_noreplace", _spy_publish)

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal clone_count, list_lock_verified_count
            nonlocal clone_lock_verified, list_calls_while_clone_active, clone_active
            if argv[1] == "list":
                if clone_active:
                    list_calls_while_clone_active += 1
                _assert_ensure_lock_held()
                list_lock_verified_count += 1
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(tart_home)))
            if argv[1] == "clone":
                _assert_ensure_lock_held()
                clone_lock_verified = True
                clone_count += 1
                clone_active = True
                clone_started.set()
                assert allow_clone_finish.wait(timeout=5.0)
                _write_fake_tart_vm_config(tart_home, argv[3])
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
        assert publish_lock_verified is True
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

    def test_ensure_device_pins_captured_store_across_symlink_retarget_and_store_swap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R14 #1: pin captured store across disk-space, journals, clone, metadata & publish."""
        paths = SimboxPaths(home=tmp_path / "home")
        store_a = (tmp_path / "store-a").resolve()
        store_b = (tmp_path / "store-b").resolve()
        for st_dir in (store_a, store_b):
            (st_dir / "tmp").mkdir(parents=True)
            (st_dir / "cache" / "OCIs").mkdir(parents=True)
            (st_dir / "vms").mkdir(parents=True)
        tart_link = tmp_path / "tart-active-link"
        os.symlink(store_a, tart_link)
        monkeypatch.setenv("TART_HOME", str(tart_link))
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # Part A: Retarget `TART_HOME` symlink from store_a -> store_b immediately after initial
        # `tart list` (before OCI disk-space check, staging journal, clone, provenance, publish).
        probed_disk_paths: list[Path] = []
        observed_cmds: list[tuple[str, str]] = []
        retargeted = False

        def _spy_disk_usage(path: Any) -> _FakeDiskUsage:
            probed_disk_paths.append(Path(path).resolve())
            return _PLENTY_DISK_USAGE

        monkeypatch.setattr(core_fs.shutil, "disk_usage", _spy_disk_usage)

        def _fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            nonlocal retargeted
            env = kwargs.get("env") or {}
            child_store = Path(str(env["TART_HOME"]))
            observed_cmds.append((argv[1], str(child_store)))
            if argv[1] == "list":
                if not retargeted:
                    retargeted = True
                    tart_link.unlink()
                    os.symlink(store_b, tart_link)
                return _completed(
                    argv,
                    stdout=_tart_list_payload(_list_fake_tart_vms(child_store)),
                )
            if argv[1] == "clone":
                _write_fake_tart_vm_config(child_store, argv[3])
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths)
        spec = DeviceSpec(
            name="pinned-oci-vm",
            platform="macos",
            preset="ghcr.io/cirruslabs/macos-tahoe-base:latest",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        res = driver.ensure_device(spec)

        assert res.ok is True
        assert res.data["action"] == "cloned"
        assert retargeted is True
        # Every subprocess and disk-space probe stayed pinned to store_a (never store_b!).
        assert observed_cmds == [("list", str(store_a)), ("clone", str(store_a))]
        assert probed_disk_paths
        assert all(p == store_a or store_a in p.parents for p in probed_disk_paths)
        assert not any(p == store_b or store_b in p.parents for p in probed_disk_paths)
        # Published VM and provenance live strictly in store_a; store_b stays completely clean!
        assert (store_a / "vms" / "pinned-oci-vm" / "config.json").is_file()
        assert not (store_b / "vms" / "pinned-oci-vm").exists()
        store_a_meta = driver._load_vm_meta_record("pinned-oci-vm", tart_home=store_a)
        assert store_a_meta is not None
        assert store_a_meta["tart_home"] == str(store_a)
        assert driver._load_vm_meta_record("pinned-oci-vm", tart_home=store_b) is None
        assert not driver._vm_meta_dir_for_store(store_b).exists()

        # Part B: Captured store_a is swapped on disk to a different directory `(st_dev, st_ino)`
        # mid-ensure -> aborts with FabricError BEFORE pruning Part A's provenance or cloning!
        orig_meta_path = driver._vm_meta_record_path("pinned-oci-vm", tart_home=store_a)
        orig_meta_bytes = orig_meta_path.read_bytes()
        tart_link.unlink()
        os.symlink(store_a, tart_link)
        swapped_store_a = tmp_path / "store-a-old"
        swap_triggered = False

        def _fake_run_swap(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            nonlocal swap_triggered
            env = kwargs.get("env") or {}
            child_store = Path(str(env["TART_HOME"]))
            if argv[1] == "list":
                if not swap_triggered:
                    swap_triggered = True
                    # Move original store_a aside and create a brand-new directory at the same path
                    # with a distinct inode.
                    store_a.rename(swapped_store_a)
                    (store_a / "vms").mkdir(parents=True)
                return _completed(
                    argv,
                    stdout=_tart_list_payload(_list_fake_tart_vms(child_store)),
                )
            raise AssertionError(f"Clone/tool should not run after store swap: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_swap)
        with pytest.raises(FabricError, match="changed or became unavailable during ensure"):
            driver.ensure_device(
                DeviceSpec(
                    name="swap-victim",
                    platform="macos",
                    preset="macos-26-base",
                    runtime="macos-26",
                )
            )
        assert not (store_a / "vms" / "swap-victim").exists()
        # CR R15 #5 / BODY #1: Original provenance for Part A MUST remain completely untouched!
        assert orig_meta_path.read_bytes() == orig_meta_bytes

        # Restore original store_a and re-run Part A's runtime-constrained ensure -> returns
        # `exists` without cloning!
        shutil.rmtree(store_a)
        swapped_store_a.rename(store_a)

        def _fake_run_restored(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            env = kwargs.get("env") or {}
            child_store = Path(str(env["TART_HOME"]))
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(_list_fake_tart_vms(child_store)),
                )
            raise AssertionError(f"Restored store must reuse existing VM without running: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_restored)
        res_restored = driver.ensure_device(spec)
        assert res_restored.ok is True
        assert res_restored.data["action"] == "exists"
        assert res_restored.data["created"] is False

    def test_first_staging_journal_syncs_parent_meta_dir_before_clone(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R15 #3 + R16 #1/BODY #1: sync parent hierarchy BEFORE clone & across drivers."""
        tart_home = (tmp_path / "tart-home-meta-sync").resolve()
        (tart_home / "vms").mkdir(parents=True)
        # Fresh non-existent SIMBOX_HOME inside a new parent to test full parent hierarchy sync!
        paths = SimboxPaths(home=tmp_path / "fresh-parent" / "simbox-home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        driver = MacTartVmDriver(paths=paths, tart_home=tart_home)
        meta_dir = driver._vm_meta_dir_for_store(tart_home)
        meta_root = driver._vm_meta_root_dir
        fabric_dir = paths.home / "fabric"
        staging_dir = driver._vm_staging_dir_for_store(tart_home)
        vm_staging_dir = driver._vm_staging_dir_for("durable-stage-vm", tart_home=tart_home)

        real_fsync_strict = mac_tart_vm._fsync_dir_strict
        fail_meta_dir_sync = True
        synced_dirs: list[Path] = []
        clone_calls: list[list[str]] = []
        synced_before_clone: list[Path] = []

        def _spy_fsync_strict(directory: Path) -> None:
            synced_dirs.append(directory.resolve())
            if fail_meta_dir_sync and directory.resolve() == meta_dir.resolve():
                raise OSError(errno.EIO, f"simulated meta_dir sync failure on {directory}")
            real_fsync_strict(directory)

        def _fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            env = kwargs.get("env") or {}
            child_store = Path(str(env["TART_HOME"]))
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(child_store)))
            if argv[1] == "clone":
                # CR R16 BODY #1: Assert EVERY required parent sync completed BEFORE `tart clone`
                # begins creating the staged VM!
                synced_before_clone.extend(synced_dirs)
                for required_parent in (
                    vm_staging_dir.resolve(),
                    staging_dir.resolve(),
                    meta_dir.resolve(),
                    meta_root.resolve(),
                    fabric_dir.resolve(),
                    paths.home.resolve(),
                    paths.home.parent.resolve(),
                    tmp_path.resolve(),
                ):
                    assert required_parent in synced_before_clone
                clone_calls.append(list(argv))
                _write_fake_tart_vm_config(child_store, argv[3])
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        monkeypatch.setattr(mac_tart_vm, "_fsync_dir_strict", _spy_fsync_strict)
        spec = DeviceSpec(
            name="durable-stage-vm",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
        )

        # Attempt 1: `meta_dir` sync fails -> MUST abort BEFORE starting `tart clone`!
        with pytest.raises(FabricError, match="Failed to persist Tart VM staging record"):
            driver.ensure_device(spec)
        assert clone_calls == []
        assert meta_dir.resolve() in synced_dirs
        assert staging_dir.is_dir()

        # Attempt 2: `staging_dir` ALREADY exists on disk, `meta_dir` sync STILL fails ->
        # MUST STILL attempt `meta_dir` sync and refuse to start `tart clone`!
        synced_dirs.clear()
        with pytest.raises(FabricError, match="Failed to persist Tart VM staging record"):
            driver.ensure_device(spec)
        assert clone_calls == []
        assert meta_dir.resolve() in synced_dirs

        # Attempt 3: Once `meta_dir` sync succeeds, full parent hierarchy is synced BEFORE clone
        # starts and the clone succeeds cleanly!
        fail_meta_dir_sync = False
        synced_dirs.clear()
        synced_before_clone.clear()
        res = driver.ensure_device(spec)
        assert res.ok is True
        assert res.data["action"] == "cloned"
        assert len(clone_calls) == 1
        assert (paths.home / "fabric" / ".tart-home-synced").is_file()
        assert not (paths.home / "fabric" / ".tart-pending-ancestors.json").exists()

        # Part B (CR R16 #1): Cross-process retry when `SIMBOX_HOME.parent` strict sync fails!
        # A brand-new driver instance on the now-existing `SIMBOX_HOME` MUST still enforce
        # `SIMBOX_HOME.parent` (and persisted multi-level ancestors) BEFORE starting `tart clone`.
        tart_home2 = (tmp_path / "tart-home-cross-proc-sync").resolve()
        (tart_home2 / "vms").mkdir(parents=True)
        paths2 = SimboxPaths(home=tmp_path / "retry-parent" / "simbox-home")
        retry_parent_dir = paths2.home.parent.resolve()
        retry_grandparent_dir = tmp_path.resolve()
        fail_home_parent_sync = True
        synced2: list[Path] = []
        clones2: list[list[str]] = []

        def _spy_fsync_parent(directory: Path) -> None:
            resolved_dir = directory.resolve()
            synced2.append(resolved_dir)
            if fail_home_parent_sync and resolved_dir == retry_parent_dir:
                raise OSError(
                    errno.EIO, f"simulated SIMBOX_HOME.parent sync failure on {directory}"
                )
            real_fsync_strict(directory)

        def _fake_run2(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            env = kwargs.get("env") or {}
            child_store = Path(str(env["TART_HOME"]))
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(child_store)))
            if argv[1] == "clone":
                assert retry_parent_dir in synced2
                assert retry_grandparent_dir in synced2
                clones2.append(list(argv))
                _write_fake_tart_vm_config(child_store, argv[3])
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "_fsync_dir_strict", _spy_fsync_parent)
        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run2)
        spec2 = DeviceSpec(
            name="cross-proc-sync-vm",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
        )

        # Driver A (missing SIMBOX_HOME): creates SIMBOX_HOME, fails syncing SIMBOX_HOME.parent!
        driver_a = MacTartVmDriver(paths=paths2, tart_home=tart_home2)
        with pytest.raises(FabricError, match="Failed to persist Tart VM staging record"):
            driver_a.ensure_device(spec2)
        assert clones2 == []
        assert paths2.home.is_dir()
        assert not (paths2.home / "fabric" / ".tart-home-synced").exists()

        # Driver B (brand-new instance, SIMBOX_HOME ALREADY exists on disk, empty in-memory state!):
        # MUST still retry `SIMBOX_HOME.parent` sync and block `tart clone` while it fails!
        synced2.clear()
        driver_b = MacTartVmDriver(paths=paths2, tart_home=tart_home2)
        with pytest.raises(FabricError, match="Failed to persist Tart VM staging record"):
            driver_b.ensure_device(spec2)
        assert clones2 == []
        assert retry_parent_dir in synced2
        assert not (paths2.home / "fabric" / ".tart-home-synced").exists()

        # Driver C (brand-new instance once parent sync recovers): syncs parent + grandparent
        # BEFORE starting `tart clone`, writes sentinel, removes pending journal, and succeeds!
        fail_home_parent_sync = False
        synced2.clear()
        driver_c = MacTartVmDriver(paths=paths2, tart_home=tart_home2)
        res_c = driver_c.ensure_device(spec2)
        assert res_c.ok is True
        assert res_c.data["action"] == "cloned"
        assert len(clones2) == 1
        assert (paths2.home / "fabric" / ".tart-home-synced").is_file()
        assert not (paths2.home / "fabric" / ".tart-pending-ancestors.json").exists()

    def test_multi_level_ancestors_still_synced_when_pending_journal_write_fails(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R17 #8: if `.tart-pending-ancestors.json` write fails on `/work/team/home`, a fresh
        driver STILL strictly syncs BOTH `/work/team` AND `/work` before starting `tart clone`."""
        tart_home = (tmp_path / "tart-home-r17-8").resolve()
        (tart_home / "vms").mkdir(parents=True)
        work_dir = (tmp_path / "work").resolve()
        team_dir = work_dir / "team"
        paths = SimboxPaths(home=team_dir / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        real_atomic_write = mac_tart_vm.atomic_write_bytes
        real_fsync_strict = mac_tart_vm._fsync_dir_strict
        fail_pending_journal_write = True
        fail_work_dir_sync = True
        synced_dirs: list[Path] = []
        clone_calls: list[list[str]] = []

        def _fail_pending_write(path: Path, data: bytes, *, mode: int | None = None) -> None:
            if fail_pending_journal_write and path.name == ".tart-pending-ancestors.json":
                raise OSError(errno.ENOSPC, "simulated ENOSPC writing pending ancestors journal")
            real_atomic_write(path, data, mode=mode)

        def _spy_fsync(directory: Path) -> None:
            resolved = directory.resolve()
            synced_dirs.append(resolved)
            if fail_work_dir_sync and resolved == work_dir:
                raise OSError(errno.EIO, f"simulated sync failure on {work_dir}")
            real_fsync_strict(directory)

        def _fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            env = kwargs.get("env") or {}
            child_store = Path(str(env["TART_HOME"]))
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(child_store)))
            if argv[1] == "clone":
                assert team_dir in synced_dirs
                assert work_dir in synced_dirs
                clone_calls.append(list(argv))
                _write_fake_tart_vm_config(child_store, argv[3])
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", _fail_pending_write)
        monkeypatch.setattr(mac_tart_vm, "_fsync_dir_strict", _spy_fsync)
        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)

        spec = DeviceSpec(
            name="r17-8-vm",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
        )

        # Driver A: creates `work/team/home`, fails pending journal write AND fails `work` sync.
        with pytest.raises(FabricError, match="Failed to persist Tart VM staging record"):
            MacTartVmDriver(paths=paths, tart_home=tart_home).ensure_device(spec)
        assert clone_calls == []
        assert paths.home.is_dir()
        assert not (paths.home / "fabric" / ".tart-pending-ancestors.json").exists()
        assert not (paths.home / "fabric" / ".tart-home-synced").exists()

        # Driver B (brand-new instance, NO pending journal on disk!): MUST STILL strictly sync
        # `work` and block `tart clone` while `work` sync fails!
        synced_dirs.clear()
        with pytest.raises(FabricError, match="Failed to persist Tart VM staging record"):
            MacTartVmDriver(paths=paths, tart_home=tart_home).ensure_device(spec)
        assert clone_calls == []
        assert team_dir in synced_dirs
        assert work_dir in synced_dirs

        # Driver C (once `work` sync recovers): syncs BOTH `work/team` AND `work` BEFORE
        # `tart clone` starts, writes `.tart-home-synced`, and succeeds!
        fail_work_dir_sync = False
        fail_pending_journal_write = False
        synced_dirs.clear()
        res = MacTartVmDriver(paths=paths, tart_home=tart_home).ensure_device(spec)
        assert res.ok is True
        assert res.data["action"] == "cloned"
        assert len(clone_calls) == 1
        assert (paths.home / "fabric" / ".tart-home-synced").is_file()

    def test_first_clone_through_apply_topology_syncs_all_created_home_ancestors_before_clone(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R17 #9: first Tart clone through `apply_topology` on missing `/work/team/home`
        strictly syncs BOTH `/work/team` AND `/work` BEFORE `tart clone` runs."""
        tart_home = (tmp_path / "tart-home-r17-9").resolve()
        (tart_home / "vms").mkdir(parents=True)
        work_dir = (tmp_path / "topo-work").resolve()
        team_dir = work_dir / "topo-team"
        paths = SimboxPaths(home=team_dir / "home")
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

        real_fsync_strict = mac_tart_vm._fsync_dir_strict
        fail_work_dir_sync = True
        synced_dirs: list[Path] = []
        clone_calls: list[list[str]] = []
        vm_running = False

        def _spy_fsync(directory: Path) -> None:
            resolved = directory.resolve()
            synced_dirs.append(resolved)
            if fail_work_dir_sync and resolved == work_dir:
                raise OSError(errno.EIO, f"simulated sync failure on {work_dir}")
            real_fsync_strict(directory)

        def _fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            env = kwargs.get("env") or {}
            child_store = Path(str(env.get("TART_HOME", tart_home)))
            if argv[1] == "--version":
                return _completed(argv, stdout="2.24.0\n")
            if argv[1] == "list":
                running_set = {"topo-clone-vm"} if vm_running else set()
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        _list_fake_tart_vms(child_store, running_names=running_set)
                    ),
                )
            if argv[1] == "clone":
                assert team_dir in synced_dirs
                assert work_dir in synced_dirs
                clone_calls.append(list(argv))
                _write_fake_tart_vm_config(child_store, argv[3])
                return _completed(argv, returncode=0)
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.81\n")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "_fsync_dir_strict", _spy_fsync)
        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)

        def _make_registry() -> DriverRegistry:
            drv = MacTartVmDriver(paths=paths, tart_home=tart_home, poll_interval=0.005)

            def _fake_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
                nonlocal vm_running
                vm_running = True
                return _FakePopen(argv)

            monkeypatch.setattr(drv, "_spawn_tart_run", _fake_spawn)
            reg = DriverRegistry()
            reg.register(drv)
            return reg

        spec = SimboxProjectSpec(
            project_name="topo-ancestor-sync",
            devices=(
                DeviceSpec(
                    name="topo-clone-vm",
                    platform="macos",
                    preset="macos-26-base",
                    runtime="macos-26",
                    backend=BackendKind.MAC_TART_VM,
                ),
            ),
        )

        # Attempt 1 via `apply_topology`: topology lock creates `topo-work/topo-team/home/fabric`
        # before Tart runs, yet Tart STILL strictly syncs `topo-work` and blocks `tart clone`
        # while `topo-work` sync fails!
        res_fail = apply_topology(
            spec,
            paths=paths,
            registry=_make_registry(),
            record_provenance=False,
        )
        assert res_fail.ok is False
        assert clone_calls == []
        assert work_dir in synced_dirs
        assert not (paths.home / "fabric" / ".tart-home-synced").exists()

        # Attempt 2 via `apply_topology` once `topo-work` sync recovers: syncs BOTH `topo-team`
        # and `topo-work` BEFORE `tart clone` starts and succeeds end-to-end!
        fail_work_dir_sync = False
        synced_dirs.clear()
        res_ok = apply_topology(
            spec,
            paths=paths,
            registry=_make_registry(),
            record_provenance=False,
        )
        assert res_ok.ok is True
        assert len(clone_calls) == 1
        assert (paths.home / "fabric" / ".tart-home-synced").is_file()

    def test_ancestor_stat_error_propagates_without_setting_sentinel_or_cloning(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R18 #2: `os.stat` OSError on an ancestor propagates without setting sentinel or
        starting `tart clone`; once `os.stat` recovers, retry syncs all ancestors before clone."""
        tart_home = (tmp_path / "tart-home-r18-2").resolve()
        (tart_home / "vms").mkdir(parents=True)
        work_dir = (tmp_path / "stat-work").resolve()
        team_dir = work_dir / "stat-team"
        paths = SimboxPaths(home=team_dir / "home")
        # Pre-create hierarchy (no pending journal, no sentinel) to isolate the ancestor walk.
        (paths.home / "fabric").mkdir(mode=0o700, parents=True)
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        real_os_stat = os.stat
        real_fsync_strict = mac_tart_vm._fsync_dir_strict
        fail_work_stat = True
        synced_dirs: list[Path] = []
        clone_calls: list[list[str]] = []

        def _flaky_stat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
            if fail_work_stat and Path(path) == work_dir:
                raise OSError(errno.EIO, f"simulated EIO statting ancestor {work_dir}")
            return real_os_stat(path, *args, **kwargs)

        def _spy_fsync(directory: Path) -> None:
            synced_dirs.append(directory.resolve())
            real_fsync_strict(directory)

        def _fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            env = kwargs.get("env") or {}
            child_store = Path(str(env["TART_HOME"]))
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(_list_fake_tart_vms(child_store)))
            if argv[1] == "clone":
                assert team_dir in synced_dirs
                assert work_dir in synced_dirs
                clone_calls.append(list(argv))
                _write_fake_tart_vm_config(child_store, argv[3])
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm.os, "stat", _flaky_stat)
        monkeypatch.setattr(mac_tart_vm, "_fsync_dir_strict", _spy_fsync)
        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)

        spec = DeviceSpec(
            name="r18-2-vm",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
        )

        # Attempt 1: `os.stat(work_dir)` raises EIO -> MUST fail closed, leave sentinel unset,
        # and NOT run `tart clone`!
        with pytest.raises(FabricError, match="Failed to inspect SIMBOX_HOME ancestor directory"):
            MacTartVmDriver(paths=paths, tart_home=tart_home).ensure_device(spec)
        assert clone_calls == []
        assert not (paths.home / "fabric" / ".tart-home-synced").exists()

        # Attempt 2: Once `os.stat` recovers, retry walks & syncs BOTH `stat-team` and
        # `stat-work` BEFORE starting `tart clone`, writes sentinel, and succeeds!
        fail_work_stat = False
        synced_dirs.clear()
        res = MacTartVmDriver(paths=paths, tart_home=tart_home).ensure_device(spec)
        assert res.ok is True
        assert res.data["action"] == "cloned"
        assert len(clone_calls) == 1
        assert (paths.home / "fabric" / ".tart-home-synced").is_file()

    def test_ensure_device_dry_run_rejects_incomplete_destination_missing_nvram(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R14 #9 + R15 #4: dry-run rejects incomplete dest with OR without runtime."""
        tart_home = (tmp_path / "tart-home-dry-incomplete").resolve()
        (tart_home / "vms").mkdir(parents=True)
        paths = SimboxPaths(home=tmp_path / "home")
        driver = MacTartVmDriver(paths=paths, tart_home=tart_home)

        # Incomplete on-disk destination: config.json + disk.img exist, but nvram.bin is missing
        # and no provenance exists. Dry-run MUST fail closed BOTH with runtime AND without runtime!
        _write_fake_tart_vm_config(tart_home, "macos-26", create_disk=True, create_nvram=False)
        spec_with_runtime = DeviceSpec(
            name="macos-26",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
        )
        spec_without_runtime = DeviceSpec(
            name="macos-26",
            platform="macos",
            preset="macos-26-base",
            runtime=None,
        )
        with pytest.raises(FabricError, match=r"incomplete.*nvram\.bin"):
            driver.ensure_device(spec_with_runtime, dry_run=True)
        with pytest.raises(FabricError, match=r"incomplete.*nvram\.bin"):
            driver.ensure_device(spec_without_runtime, dry_run=True)

        # Inverse control: once nvram.bin is present, destination is a complete existing VM so
        # dry-run accepts BOTH forms AND still bypasses template inspection even if the template
        # has a corrupt/unreadable provenance target.
        (tart_home / "vms" / "macos-26" / "nvram.bin").write_bytes(b"fake-tart-nvram")
        _write_fake_tart_vm_config(tart_home, "macos-26-base")
        template_id = driver._read_vm_instance_identity_at_dir(tart_home / "vms" / "macos-26-base")
        assert template_id is not None
        driver._save_vm_meta_record(
            "macos-26-base",
            {
                "schema_version": 1,
                "vm_name": "macos-26-base",
                "tart_home": str(tart_home),
                "source": "macos-15-base",
                "verified_runtimes": ["macos", "macos-15-base", "macos-15"],
                "instance_identity": template_id,
                "cloned_at": "2026-01-01T00:00:00+00:00",
            },
            tart_home=tart_home,
        )
        template_config = tart_home / "vms" / "macos-26-base" / "config.json"
        real_open = os.open

        def _eio_on_template(path: Any, *args: Any, **kwargs: Any) -> int:
            if Path(path) == template_config:
                raise OSError(errno.EIO, "simulated template I/O error")
            return real_open(path, *args, **kwargs)

        monkeypatch.setattr(mac_tart_vm.os, "open", _eio_on_template)
        res_with_rt = driver.ensure_device(spec_with_runtime, dry_run=True)
        assert res_with_rt.ok is True
        assert res_with_rt.data["dry_run"] is True
        res_no_rt = driver.ensure_device(spec_without_runtime, dry_run=True)
        assert res_no_rt.ok is True
        assert res_no_rt.data["dry_run"] is True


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

        def _fake_spawn(argv: list[str], *, log_fd: int, **_kw: Any) -> _FakePopen:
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
        vm_new_key = driver._sla_reservation_key("vm-new")
        assert set(ledger_at_spawn["reservations"].keys()) == {vm_new_key}
        assert ledger_at_spawn["reservations"][vm_new_key]["vm_name"] == "vm-new"
        assert ledger_at_spawn["reservations"][vm_new_key]["tart_home"] == str(
            driver._resolved_tart_home()
        )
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

        # Boot B has persisted its store-scoped reservation token before spawning `tart run`.
        key_b = driver._sla_reservation_key("vm-b")
        before_stop = _read_sla_ledger(paths)["reservations"]
        assert key_b in before_stop
        token_b = before_stop[key_b]["token"]
        assert token_b

        # Concurrent stop_device("vm-b") sees vm-b as stopped — MUST NOT remove token_b!
        stop_res = driver.stop_device("vm-b")
        assert stop_res.ok is True
        after_stop = _read_sla_ledger(paths)["reservations"]
        assert key_b in after_stop
        assert after_stop[key_b]["token"] == token_b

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
        real_fsync_dir_strict = mac_tart_vm._fsync_dir_strict

        def _flaky_fsync(directory: Path) -> None:
            if fail_fsync:
                raise OSError(errno.EIO, "simulated post-replace dir fsync failure")
            real_fsync_dir_strict(directory)

        monkeypatch.setattr(mac_tart_vm, "_fsync_dir_strict", _flaky_fsync)
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)
        monkeypatch.setattr(driver, "_spawn_tart_run", lambda argv, **_kw: _FakePopen(argv))

        with pytest.raises(FabricError, match="Failed to persist Tart SLA ledger"):
            driver.boot_device("vm-retry", boot_timeout=5.0)

        # Own token was recovered and removed; vm-other's token remained intact!
        ledger = _read_sla_ledger(paths)["reservations"]
        assert "vm-retry" not in ledger
        assert driver._sla_reservation_key("vm-retry") not in ledger
        assert ledger["vm-other"]["token"] == "other-live-token"

        # Immediate retry succeeds once fsync recovers.
        fail_fsync = False
        retry_res = driver.boot_device("vm-retry", boot_timeout=5.0)
        assert retry_res.ok is True
        assert retry_res.data["ip"] == "192.168.64.33"
        assert _read_sla_ledger(paths)["reservations"]["vm-other"]["token"] == "other-live-token"

    def test_sla_counts_running_vms_across_distinct_tart_homes_sharing_simbox_home(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R12 #2: two running VMs in store A block a 3rd VM in store B sharing SIMBOX_HOME."""
        paths = SimboxPaths(home=tmp_path / "home")
        store_a = (tmp_path / "store-a").resolve()
        store_b = (tmp_path / "store-b").resolve()
        store_a.mkdir()
        store_b.mkdir()

        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        store_state: dict[str, dict[str, bool]] = {
            str(store_a): {"vm-1": False, "vm-2": False},
            str(store_b): {"vm-1": False, "vm-2": False, "vm-3": False},
        }
        ip_counter = 10

        def _fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            nonlocal ip_counter
            env = kwargs.get("env") or {}
            store = str(env.get("TART_HOME", ""))
            assert store in store_state, f"Unexpected TART_HOME={store!r} for argv={argv}"
            if argv[1] == "list":
                entries = [
                    {
                        "Source": "local",
                        "Name": name,
                        "State": "running" if running else "stopped",
                        "Running": running,
                    }
                    for name, running in sorted(store_state[store].items())
                ]
                return _completed(argv, stdout=_tart_list_payload(entries))
            if argv[1] == "ip":
                ip_counter += 1
                return _completed(argv, stdout=f"192.168.64.{ip_counter}\n")
            if argv[1] == "stop":
                vm_name = argv[2]
                store_state[store][vm_name] = False
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)

        driver_a = MacTartVmDriver(paths=paths, tart_home=store_a, poll_interval=0.005)
        driver_b = MacTartVmDriver(paths=paths, tart_home=store_b, poll_interval=0.005)

        def _make_spawner(store_str: str) -> Any:
            def _spawn(argv: list[str], *, log_fd: int, **_kw: Any) -> _FakePopen:
                assert log_fd >= 0
                store_state[store_str][argv[-1]] = True
                return _FakePopen(argv)

            return _spawn

        monkeypatch.setattr(driver_a, "_spawn_tart_run", _make_spawner(str(store_a)))
        monkeypatch.setattr(driver_b, "_spawn_tart_run", _make_spawner(str(store_b)))

        # 1. Boot vm-1 and vm-2 to completion in store A (startup reservations released!).
        assert driver_a.boot_device("vm-1", boot_timeout=5.0).ok is True
        assert driver_a.boot_device("vm-2", boot_timeout=5.0).ok is True
        ledger_after_a = _read_sla_ledger(paths)
        assert ledger_after_a["reservations"] == {}
        assert str(store_a) in ledger_after_a["known_stores"]

        # 2. Booting vm-3 in store B MUST fail closed even with empty reservations!
        with pytest.raises(FabricError) as exc_b3:
            driver_b.boot_device("vm-3", boot_timeout=5.0)
        msg_b3 = str(exc_b3.value)
        assert "vm-1" in msg_b3 and "vm-2" in msg_b3 and str(store_a) in msg_b3

        # 3. Booting vm-1 in store B (SAME VM name as store A!) MUST ALSO fail closed!
        with pytest.raises(FabricError) as exc_b1:
            driver_b.boot_device("vm-1", boot_timeout=5.0)
        assert str(store_a) in str(exc_b1.value)

        # 4. Stop vm-1 in store A -> 1/2 slots used -> store B can now boot its own vm-1!
        assert driver_a.stop_device("vm-1").ok is True
        res_b1 = driver_b.boot_device("vm-1", boot_timeout=5.0)
        assert res_b1.ok is True
        assert _read_sla_ledger(paths)["reservations"] == {}

        # 5. Now (store_a, vm-2) + (store_b, vm-1) = 2 active VMs -> 3rd VM in EITHER store fails!
        with pytest.raises(FabricError) as exc_a1:
            driver_a.boot_device("vm-1", boot_timeout=5.0)
        assert str(store_b) in str(exc_a1.value)
        with pytest.raises(FabricError) as exc_b2:
            driver_b.boot_device("vm-2", boot_timeout=5.0)
        assert str(store_a) in str(exc_b2.value)

    def test_sla_cross_store_same_vm_name_reservations_and_already_running_registration(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R12 #2: store-scoped reservations allow distinct stores to boot same VM name."""
        paths = SimboxPaths(home=tmp_path / "home")
        store_a = (tmp_path / "store-a").resolve()
        store_b = (tmp_path / "store-b").resolve()
        store_a.mkdir()
        store_b.mkdir()

        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        store_state: dict[str, dict[str, bool]] = {
            str(store_a): {"ci-runner": False, "vm-extra": False},
            str(store_b): {"ci-runner": False, "vm-extra": False},
        }

        def _fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            env = kwargs.get("env") or {}
            store = str(env.get("TART_HOME", ""))
            if argv[1] == "list":
                entries = [
                    {
                        "Source": "local",
                        "Name": name,
                        "State": "running" if running else "stopped",
                        "Running": running,
                    }
                    for name, running in sorted(store_state[store].items())
                ]
                return _completed(argv, stdout=_tart_list_payload(entries))
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.55\n")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)

        driver_a = MacTartVmDriver(paths=paths, tart_home=store_a, poll_interval=0.005)
        driver_b = MacTartVmDriver(paths=paths, tart_home=store_b, poll_interval=0.005)

        # Seed an active store-scoped reservation for (store_a, "ci-runner").
        key_a = driver_a._sla_reservation_key("ci-runner")
        driver_a._save_sla_ledger(
            {
                key_a: {
                    "tart_home": str(store_a),
                    "vm_name": "ci-runner",
                    "pid": os.getpid(),
                    "token": "tok-store-a",
                    "acquired_at": time.time(),
                    "expires_at": time.time() + 120.0,
                }
            },
            known_stores=[str(store_a)],
        )

        # Same store duplicate boot MUST still be rejected!
        with pytest.raises(FabricError, match="already has an active startup reservation"):
            driver_a.boot_device("ci-runner", boot_timeout=5.0)

        # Distinct store booting same VM name "ci-runner" MUST be admitted as slot 2 of 2!
        def _spawn_b(argv: list[str], *, log_fd: int, **_kw: Any) -> _FakePopen:
            assert log_fd >= 0
            store_state[str(store_b)][argv[-1]] = True
            return _FakePopen(argv)

        monkeypatch.setattr(driver_b, "_spawn_tart_run", _spawn_b)
        res_b = driver_b.boot_device("ci-runner", boot_timeout=5.0)
        assert res_b.ok is True

        # Store A reservation is still intact, and (store_b, "ci-runner") is running -> 2/2 full!
        assert key_a in _read_sla_ledger(paths)["reservations"]
        with pytest.raises(FabricError, match="Apple macOS SLA"):
            driver_b.boot_device("vm-extra", boot_timeout=5.0)

        # Clean ledger, mark 2 VMs already running in store A externally, and call
        # boot_device("ci-runner") on store A (already_running) -> registers store A!
        (paths.home / "fabric" / "tart-sla.json").unlink()
        store_state[str(store_a)]["ci-runner"] = True
        store_state[str(store_a)]["vm-extra"] = True
        store_state[str(store_b)]["ci-runner"] = False
        already = driver_a.boot_device("ci-runner", boot_timeout=5.0)
        assert already.ok is True
        assert already.data["lifecycle_transition"] == "already_running"
        assert str(store_a) in _read_sla_ledger(paths)["known_stores"]

        # Store B MUST observe store A's 2 running VMs and fail closed!
        with pytest.raises(FabricError, match="Apple macOS SLA"):
            driver_b.boot_device("ci-runner", boot_timeout=5.0)

    def test_sla_fails_closed_on_unobservable_coordinated_store_and_prunes_deleted_store(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R12 #2: unobservable sibling store fails closed; confirmed-deleted store prunes."""
        paths = SimboxPaths(home=tmp_path / "home")
        store_a = (tmp_path / "store-a").resolve()
        store_b = (tmp_path / "store-b").resolve()
        store_a.mkdir()
        store_b.mkdir()

        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        fail_store_a_list = True
        store_b_running = False

        def _fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            env = kwargs.get("env") or {}
            store = str(env.get("TART_HOME", ""))
            if argv[1] == "list":
                if store == str(store_a) and fail_store_a_list:
                    return _completed(argv, returncode=1, stderr="store A unavailable")
                if store == str(store_b):
                    return _completed(
                        argv,
                        stdout=_tart_list_payload(
                            [
                                {
                                    "Source": "local",
                                    "Name": "vm-b",
                                    "State": "running" if store_b_running else "stopped",
                                    "Running": store_b_running,
                                }
                            ]
                        ),
                    )
                return _completed(argv, stdout=_tart_list_payload([]))
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.77\n")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)

        driver_b = MacTartVmDriver(paths=paths, tart_home=store_b, poll_interval=0.005)

        def _spawn_b(argv: list[str], *, log_fd: int, **_kw: Any) -> _FakePopen:
            nonlocal store_b_running
            assert log_fd >= 0
            store_b_running = True
            return _FakePopen(argv)

        monkeypatch.setattr(driver_b, "_spawn_tart_run", _spawn_b)

        # Register store_a in known_stores.
        driver_b._save_sla_ledger({}, known_stores=[str(store_a)])

        # Case A: `tart list` fails on store_a -> MUST fail closed!
        with pytest.raises(FabricError, match="Cannot verify Apple 2-VM-per-host SLA"):
            driver_b.boot_device("vm-b", boot_timeout=5.0)

        # Case B: store_a replaced with a symlink -> MUST fail closed!
        fail_store_a_list = False
        store_a.rmdir()
        other_target = (tmp_path / "other-target").resolve()
        other_target.mkdir()
        os.symlink(other_target, store_a)
        with pytest.raises(FabricError, match="symlinked or not a directory"):
            driver_b.boot_device("vm-b", boot_timeout=5.0)
        store_a.unlink()

        # Case C: store_a replaced with a regular file -> MUST fail closed!
        store_a.write_text("not a dir", encoding="utf-8")
        with pytest.raises(FabricError, match="symlinked or not a directory"):
            driver_b.boot_device("vm-b", boot_timeout=5.0)
        store_a.unlink()

        # Case D: transient EACCES from os.lstat on store_a -> MUST fail closed!
        real_lstat = mac_tart_vm.os.lstat

        def _eacces_on_store_a(path: Any, *args: Any, **kwargs: Any) -> Any:
            if Path(path) == store_a:
                raise PermissionError(errno.EACCES, "Permission denied", str(path))
            return real_lstat(path, *args, **kwargs)

        monkeypatch.setattr(mac_tart_vm.os, "lstat", _eacces_on_store_a)
        with pytest.raises(FabricError, match="Cannot verify Apple 2-VM-per-host SLA"):
            driver_b.boot_device("vm-b", boot_timeout=5.0)
        monkeypatch.setattr(mac_tart_vm.os, "lstat", real_lstat)

        # Case E: corrupt relative path in known_stores -> MUST fail closed!
        ledger_path = paths.home / "fabric" / "tart-sla.json"
        ledger_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "known_stores": ["relative/bad-store"],
                    "reservations": {},
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(FabricError, match="Corrupt Tart SLA ledger"):
            driver_b.boot_device("vm-b", boot_timeout=5.0)

        # Case F: store_a confirmed absent (ENOENT) with no active reservations -> pruned cleanly!
        driver_b._save_sla_ledger({}, known_stores=[str(store_a)])
        res = driver_b.boot_device("vm-b", boot_timeout=5.0)
        assert res.ok is True
        final_ledger = _read_sla_ledger(paths)
        assert str(store_a) not in final_ledger["known_stores"]
        assert final_ledger["known_stores"] == [str(store_b)]

    def test_resolved_tart_home_and_sla_ledger_reject_control_char_store_before_admission(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R13 #3: tab/control-char tart_home fails closed before admission or ledger write."""
        paths = SimboxPaths(home=tmp_path / "home")
        bad_tab_store = tmp_path / "bad\tstore"
        bad_tab_store.mkdir()
        clean_link_to_tab = tmp_path / "clean-link-to-tab"
        os.symlink(bad_tab_store, clean_link_to_tab)

        good_store = (tmp_path / "good-store").resolve()
        good_store.mkdir()

        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        seen_cmds: list[list[str]] = []
        good_running = False

        def _fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            env = kwargs.get("env") or {}
            assert env.get("TART_HOME") == str(good_store)
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-good",
                                "State": "running" if good_running else "stopped",
                                "Running": good_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.88\n")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)

        # 1. Explicit tart_home with tab fails closed before any subprocess or ledger write.
        bad_driver = MacTartVmDriver(paths=paths, tart_home=bad_tab_store, poll_interval=0.005)
        with pytest.raises(FabricError, match="control characters"):
            bad_driver.boot_device("vm-tab", boot_timeout=5.0)
        assert seen_cmds == []
        assert not (paths.home / "fabric" / "tart-sla.json").exists()

        # 2. Clean symlink resolving to a directory with a tab ALSO fails closed before admission!
        link_driver = MacTartVmDriver(paths=paths, tart_home=clean_link_to_tab, poll_interval=0.005)
        with pytest.raises(FabricError, match="control characters"):
            link_driver.boot_device("vm-tab-link", boot_timeout=5.0)
        assert seen_cmds == []
        assert not (paths.home / "fabric" / "tart-sla.json").exists()

        # 3. Direct _save_sla_ledger rejects invalid store in both known_stores and reservations.
        good_driver = MacTartVmDriver(paths=paths, tart_home=good_store, poll_interval=0.005)
        with pytest.raises(FabricError, match="invalid Tart store path"):
            good_driver._save_sla_ledger({}, known_stores=[str(bad_tab_store)])
        with pytest.raises(FabricError, match="invalid Tart store path"):
            good_driver._save_sla_ledger(
                {
                    "bad-key": {
                        "tart_home": str(bad_tab_store),
                        "vm_name": "vm-tab",
                        "pid": os.getpid(),
                        "token": "tok",
                        "acquired_at": time.time(),
                        "expires_at": time.time() + 60.0,
                    }
                },
                known_stores=[str(good_store)],
            )
        assert not (paths.home / "fabric" / "tart-sla.json").exists()

        # 4. Subsequent boot on a valid store sharing SIMBOX_HOME succeeds cleanly.
        def _spawn_good(argv: list[str], *, log_fd: int, **_kw: Any) -> _FakePopen:
            nonlocal good_running
            assert log_fd >= 0
            good_running = True
            return _FakePopen(argv)

        monkeypatch.setattr(good_driver, "_spawn_tart_run", _spawn_good)
        res = good_driver.boot_device("vm-good", boot_timeout=5.0)
        assert res.ok is True
        assert _read_sla_ledger(paths)["reservations"] == {}

    def test_sla_deduplicates_respelled_store_by_fs_identity_and_preserves_case_sensitive_stores(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R13 #4: deduplicate by (st_dev, st_ino); keep case-sensitive dirs separate."""
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # Part A: Simulate case-insensitive APFS where `/.../Tart` and `/.../tart` are TWO path
        # spellings of the SAME directory (identical st_dev & st_ino, each resolving to itself).
        store_upper = (tmp_path / "Tart").resolve()
        store_upper.mkdir()
        store_lower = store_upper.parent / "tart"
        real_upper_stat = os.lstat(store_upper)

        real_lstat = os.lstat
        real_stat = os.stat
        real_path_resolve = Path.resolve

        def _ci_lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
            if Path(path) == store_lower:
                return real_upper_stat
            return real_lstat(path, *args, **kwargs)

        def _ci_stat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
            if Path(path) == store_lower:
                return real_upper_stat
            return real_stat(path, *args, **kwargs)

        def _ci_resolve(self_path: Path, strict: bool = False) -> Path:
            if self_path == store_lower:
                return store_lower
            return real_path_resolve(self_path, strict=strict)

        monkeypatch.setattr(mac_tart_vm.os, "lstat", _ci_lstat)
        monkeypatch.setattr(mac_tart_vm.os, "stat", _ci_stat)
        monkeypatch.setattr(Path, "resolve", _ci_resolve)

        shared_vms = {"vm-1": False, "vm-2": False, "vm-3": False}
        list_envs: list[str] = []

        def _fake_ci_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            env = kwargs.get("env") or {}
            store_env = str(env.get("TART_HOME", ""))
            assert store_env in {str(store_upper), str(store_lower)}
            if argv[1] == "list":
                list_envs.append(store_env)
                entries = [
                    {
                        "Source": "local",
                        "Name": name,
                        "State": "running" if running else "stopped",
                        "Running": running,
                    }
                    for name, running in sorted(shared_vms.items())
                ]
                return _completed(argv, stdout=_tart_list_payload(entries))
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.91\n")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_ci_run)
        driver_upper = MacTartVmDriver(paths=paths, tart_home=store_upper, poll_interval=0.005)
        driver_lower = MacTartVmDriver(paths=paths, tart_home=store_lower, poll_interval=0.005)

        def _spawn_ci(argv: list[str], *, log_fd: int, **_kw: Any) -> _FakePopen:
            assert log_fd >= 0
            shared_vms[argv[-1]] = True
            return _FakePopen(argv)

        monkeypatch.setattr(driver_upper, "_spawn_tart_run", _spawn_ci)
        monkeypatch.setattr(driver_lower, "_spawn_tart_run", _spawn_ci)

        # Boot vm-1 under upper spelling -> records store_upper in known_stores.
        assert driver_upper.boot_device("vm-1", boot_timeout=5.0).ok is True
        assert _read_sla_ledger(paths)["known_stores"] == [str(store_upper)]

        # Boot vm-2 under lower spelling -> SAME (st_dev, st_ino)! Must NOT double-count vm-1
        # and must NOT list store_upper a second time during admission!
        list_envs.clear()
        res_vm2 = driver_lower.boot_device("vm-2", boot_timeout=5.0)
        assert res_vm2.ok is True
        # First list is admission (only store_lower!), second list is readiness poll.
        assert all(s == str(store_lower) for s in list_envs)
        # Known stores collapses to a single spelling for this (st_dev, st_ino)!
        assert len(_read_sla_ledger(paths)["known_stores"]) == 1

        # 3rd VM still rejected at the 2-VM cap.
        with pytest.raises(FabricError, match="Apple macOS SLA"):
            driver_upper.boot_device("vm-3", boot_timeout=5.0)

        # Same fs-identity reservation key blocks duplicate boot across respelled paths.
        key_upper = driver_upper._sla_reservation_key("vm-3")
        key_lower = driver_lower._sla_reservation_key("vm-3")
        assert key_upper == key_lower
        assert key_upper.startswith(f"fs:{real_upper_stat.st_dev}:{real_upper_stat.st_ino}:")
        driver_upper._save_sla_ledger(
            {
                key_upper: {
                    "tart_home": str(store_upper),
                    "store_dev": int(real_upper_stat.st_dev),
                    "store_ino": int(real_upper_stat.st_ino),
                    "vm_name": "vm-3",
                    "pid": os.getpid(),
                    "token": "tok-respelled",
                    "acquired_at": time.time(),
                    "expires_at": time.time() + 120.0,
                }
            },
            known_stores=[str(store_upper)],
        )
        with pytest.raises(FabricError, match="already has an active startup reservation"):
            driver_lower.boot_device("vm-3", boot_timeout=5.0)

        # Part B (Inverse control — case-sensitive filesystem): TWO genuinely distinct dirs
        # differing only by case have DIFFERENT st_ino and MUST remain distinct stores!
        # Use two real backing dirs with names that stay distinct on case-insensitive APFS
        # and mock ONLY the path-to-identity mapping for the case-only spellings.
        monkeypatch.setattr(mac_tart_vm.os, "lstat", real_lstat)
        monkeypatch.setattr(mac_tart_vm.os, "stat", real_stat)
        monkeypatch.setattr(Path, "resolve", real_path_resolve)

        cs_paths = SimboxPaths(home=tmp_path / "cs-home")
        cs_upper_backing = (tmp_path / "case-store-backing-upper").resolve()
        cs_lower_backing = (tmp_path / "case-store-backing-lower").resolve()
        cs_upper_backing.mkdir()
        cs_lower_backing.mkdir()
        cs_upper_stat = real_lstat(cs_upper_backing)
        cs_lower_stat = real_lstat(cs_lower_backing)
        assert cs_upper_stat.st_ino != cs_lower_stat.st_ino

        cs_upper = tmp_path.resolve() / "CaseStore"
        cs_lower = tmp_path.resolve() / "casestore"
        cs_stat_map: dict[Path, os.stat_result] = {
            cs_upper: cs_upper_stat,
            cs_lower: cs_lower_stat,
        }

        def _cs_lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
            mapped = cs_stat_map.get(Path(path))
            if mapped is not None:
                return mapped
            return real_lstat(path, *args, **kwargs)

        def _cs_stat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
            mapped = cs_stat_map.get(Path(path))
            if mapped is not None:
                return mapped
            return real_stat(path, *args, **kwargs)

        def _cs_resolve(self_path: Path, strict: bool = False) -> Path:
            if self_path in cs_stat_map:
                return self_path
            return real_path_resolve(self_path, strict=strict)

        monkeypatch.setattr(mac_tart_vm.os, "lstat", _cs_lstat)
        monkeypatch.setattr(mac_tart_vm.os, "stat", _cs_stat)
        monkeypatch.setattr(Path, "resolve", _cs_resolve)

        cs_state: dict[str, dict[str, bool]] = {
            str(cs_upper): {"vm-1": False, "vm-2": False},
            str(cs_lower): {"vm-1": False, "vm-2": False},
        }

        def _fake_cs_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            env = kwargs.get("env") or {}
            st_env = str(env.get("TART_HOME", ""))
            if argv[1] == "list":
                entries = [
                    {
                        "Source": "local",
                        "Name": name,
                        "State": "running" if running else "stopped",
                        "Running": running,
                    }
                    for name, running in sorted(cs_state[st_env].items())
                ]
                return _completed(argv, stdout=_tart_list_payload(entries))
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.92\n")
            if argv[1] == "stop":
                cs_state[st_env][argv[2]] = False
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_cs_run)
        d_cs_upper = MacTartVmDriver(paths=cs_paths, tart_home=cs_upper, poll_interval=0.005)
        d_cs_lower = MacTartVmDriver(paths=cs_paths, tart_home=cs_lower, poll_interval=0.005)
        assert d_cs_upper._sla_reservation_key("vm-1") != d_cs_lower._sla_reservation_key("vm-1")

        def _make_cs_spawn(store_str: str) -> Any:
            def _sp(argv: list[str], *, log_fd: int, **_kw: Any) -> _FakePopen:
                assert log_fd >= 0
                cs_state[store_str][argv[-1]] = True
                return _FakePopen(argv)

            return _sp

        monkeypatch.setattr(d_cs_upper, "_spawn_tart_run", _make_cs_spawn(str(cs_upper)))
        monkeypatch.setattr(d_cs_lower, "_spawn_tart_run", _make_cs_spawn(str(cs_lower)))

        assert d_cs_upper.boot_device("vm-1", boot_timeout=5.0).ok is True
        assert d_cs_lower.boot_device("vm-1", boot_timeout=5.0).ok is True
        # Now 1 running in CaseStore + 1 running in casestore = 2 distinct VMs -> 3rd blocked!
        with pytest.raises(FabricError, match="Apple macOS SLA"):
            d_cs_upper.boot_device("vm-2", boot_timeout=5.0)
        with pytest.raises(FabricError, match="Apple macOS SLA"):
            d_cs_lower.boot_device("vm-2", boot_timeout=5.0)

    def test_boot_device_pins_admitted_store_across_symlink_retarget_and_vanished_store(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R13 #2: pin admitted store through spawn/poll/ip/cleanup/release across retarget."""
        paths = SimboxPaths(home=tmp_path / "home")
        store_a = (tmp_path / "store-a").resolve()
        store_b = (tmp_path / "store-b").resolve()
        store_a.mkdir()
        store_b.mkdir()
        tart_link = tmp_path / "tart-active-link"
        os.symlink(store_a, tart_link)
        monkeypatch.setenv("TART_HOME", str(tart_link))
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # Part A: Retarget TART_HOME symlink to store_b AFTER admission and BEFORE spawn.
        # Real _spawn_tart_run, readiness poll, tart ip, and release MUST stay pinned to store_a!
        store_a_running = False
        recorded_ops: list[tuple[str, str]] = []
        fail_ip = False

        def _fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            env = kwargs.get("env") or {}
            store_env = str(env.get("TART_HOME", ""))
            recorded_ops.append((argv[1], store_env))
            if argv[1] == "list":
                assert store_env == str(store_a), f"Drifted to {store_env}"
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-pin",
                                "State": "running" if store_a_running else "stopped",
                                "Running": store_a_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                assert store_env == str(store_a), f"IP drifted to {store_env}"
                if fail_ip:
                    return _completed(argv, returncode=1, stderr="ip failed")
                return _completed(argv, stdout="192.168.64.99\n")
            if argv[1] == "stop":
                assert store_env == str(store_a), f"Stop drifted to {store_env}"
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        def _stop_store_a() -> None:
            nonlocal store_a_running
            store_a_running = False

        class _CapturingPopen:
            def __new__(cls, argv: list[str], **kwargs: Any) -> _FakePopen:  # type: ignore[misc]
                nonlocal store_a_running
                env = kwargs.get("env") or {}
                store_env = str(env.get("TART_HOME", ""))
                recorded_ops.append(("run", store_env))
                assert store_env == str(store_a), f"Spawn drifted to {store_env}"
                store_a_running = True
                return _FakePopen(argv, on_terminate=_stop_store_a)

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        monkeypatch.setattr(mac_tart_vm.subprocess, "Popen", _CapturingPopen)

        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)
        real_open_log = driver._open_vm_log_fd

        retarget_on_open_log = True

        def _retarget_hook(vm_name: str) -> tuple[int, Path]:
            if retarget_on_open_log:
                # Retarget symlink AFTER admission + reservation, right before spawn!
                tart_link.unlink()
                os.symlink(store_b, tart_link)
            return real_open_log(vm_name)

        monkeypatch.setattr(driver, "_open_vm_log_fd", _retarget_hook)

        res_ok = driver.boot_device("vm-pin", boot_timeout=5.0)
        assert res_ok.ok is True
        assert [op for op, _ in recorded_ops] == ["list", "run", "list", "ip"]
        assert all(store == str(store_a) for _, store in recorded_ops)
        # Reservation for store_a was cleanly released even though TART_HOME now points to store_b!
        assert _read_sla_ledger(paths)["reservations"] == {}

        # Part B: Failure cleanup stays pinned to store_a even after symlink retarget to store_b!
        tart_link.unlink()
        os.symlink(store_a, tart_link)
        store_a_running = False
        recorded_ops.clear()
        fail_ip = True
        retarget_on_open_log = True
        res_fail = driver.boot_device("vm-pin", boot_timeout=5.0)
        assert res_fail.ok is False
        assert ("stop", str(store_a)) not in recorded_ops
        assert [op for op, _ in recorded_ops] == ["list", "run", "list", "ip", "list"]
        assert all(store == str(store_a) for _, store in recorded_ops)
        assert _read_sla_ledger(paths)["reservations"] == {}

        # Part C: Admitted store vanishes mid-boot -> fails boot without spawning in store_b
        # AND releases store_a's reservation cleanly using saved (st_dev, st_ino)!
        tart_link.unlink()
        os.symlink(store_a, tart_link)
        store_a_running = False
        recorded_ops.clear()
        fail_ip = False
        retarget_on_open_log = False
        real_verify = driver._verify_admitted_store_available
        vanish_before_spawn = True

        def _vanish_then_verify(home: Path, expected_fs_id: tuple[int, int] | None) -> None:
            nonlocal vanish_before_spawn
            if vanish_before_spawn:
                vanish_before_spawn = False
                store_a.rmdir()
                tart_link.unlink()
                os.symlink(store_b, tart_link)
            real_verify(home, expected_fs_id)

        monkeypatch.setattr(driver, "_verify_admitted_store_available", _vanish_then_verify)
        res_vanished = driver.boot_device("vm-pin", boot_timeout=5.0)
        assert res_vanished.ok is False
        assert "no longer available" in res_vanished.detail
        assert res_vanished.data["did_transition"] is False
        assert all(op != "run" for op, _ in recorded_ops)
        assert _read_sla_ledger(paths)["reservations"] == {}

    def test_sla_same_store_admission_lists_after_reconciliation_and_keeps_live_child_pid(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R14 #2: same-store admission lists AFTER reconciliation & retains live child_pid."""
        paths = SimboxPaths(home=tmp_path / "home")
        store = (tmp_path / "store").resolve()
        store.mkdir()
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # Part A: Owner Simbox process for vm-1 dies right as vm-1 enters running state (no
        # child_pid recorded yet). Admission MUST reconcile the ledger BEFORE listing local VMs
        # so vm-1 is observed running alongside vm-2 and vm-3 is rejected under the 2-VM SLA!
        dead_owner_pid = 991001
        live_child_pid = 991002
        child_is_alive = True
        real_kill = os.kill

        def _fake_kill(pid: int, sig: int) -> None:
            if sig == 0 and pid == dead_owner_pid:
                raise ProcessLookupError(errno.ESRCH, "No such process")
            if sig == 0 and pid == live_child_pid:
                if not child_is_alive:
                    raise ProcessLookupError(errno.ESRCH, "No such process")
                return
            real_kill(pid, sig)

        monkeypatch.setattr(mac_tart_vm.os, "kill", _fake_kill)

        driver = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        res_key_vm1 = driver._sla_reservation_key("vm-1")
        driver._save_sla_ledger(
            {
                res_key_vm1: {
                    "tart_home": str(store),
                    "vm_name": "vm-1",
                    "pid": dead_owner_pid,
                    "token": "tok-dead-owner",
                    "acquired_at": time.time() - 5.0,
                    "expires_at": time.time() + 120.0,
                }
            },
            known_stores=[str(store)],
        )

        event_order: list[str] = []
        vm1_running = False
        vm2_running = True
        vm3_running = False

        real_reconcile = driver._load_and_reconcile_sla_ledger

        def _spy_reconcile(*, now: float) -> tuple[dict[str, dict[str, Any]], list[str], bool]:
            nonlocal vm1_running
            event_order.append("reconcile")
            result = real_reconcile(now=now)
            # Simulate vm-1 becoming visible in `tart list` right as owner died/reconciled!
            vm1_running = True
            return result

        monkeypatch.setattr(driver, "_load_and_reconcile_sla_ledger", _spy_reconcile)

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                event_order.append("list")
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-1",
                                "State": "running" if vm1_running else "stopped",
                                "Running": vm1_running,
                            },
                            {
                                "Source": "local",
                                "Name": "vm-2",
                                "State": "running" if vm2_running else "stopped",
                                "Running": vm2_running,
                            },
                            {
                                "Source": "local",
                                "Name": "vm-3",
                                "State": "running" if vm3_running else "stopped",
                                "Running": vm3_running,
                            },
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.55\n")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)

        with pytest.raises(FabricError, match="Apple macOS SLA"):
            driver.boot_device("vm-3", boot_timeout=5.0)
        assert event_order[:2] == ["reconcile", "list"]

        # Part B: Dead owner PID + LIVE detached `child_pid` while vm-1 is NOT yet reported
        # `Running: true` -> reservation MUST survive reconciliation and block vm-3!
        monkeypatch.setattr(driver, "_load_and_reconcile_sla_ledger", real_reconcile)
        vm1_running = False
        child_is_alive = True
        driver._save_sla_ledger(
            {
                res_key_vm1: {
                    "tart_home": str(store),
                    "vm_name": "vm-1",
                    "pid": dead_owner_pid,
                    "child_pid": live_child_pid,
                    "token": "tok-live-child",
                    "acquired_at": time.time() - 5.0,
                    "expires_at": time.time() + 120.0,
                }
            },
            known_stores=[str(store)],
        )

        with pytest.raises(FabricError, match="Apple macOS SLA"):
            driver.boot_device("vm-3", boot_timeout=5.0)
        assert res_key_vm1 in _read_sla_ledger(paths)["reservations"]

        # Once `child_pid` exits and vm-1 is still stopped, reconciliation prunes the stale
        # reservation and vm-3 boots cleanly!
        child_is_alive = False

        def _fake_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm3_running
            vm3_running = True
            return _FakePopen(argv, pid=live_child_pid + 1)

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)
        res_vm3 = driver.boot_device("vm-3", boot_timeout=5.0)
        assert res_vm3.ok is True
        assert res_key_vm1 not in _read_sla_ledger(paths)["reservations"]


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

    def test_boot_device_checks_active_reservation_before_already_running(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R3 #7: running VM with active startup reservation must NOT return already_running."""
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        vms_json = _tart_list_payload(
            [{"Source": "local", "Name": "vm-starting", "State": "running", "Running": True}]
        )
        monkeypatch.setattr(
            mac_tart_vm,
            "run_bounded",
            lambda argv, **_kw: _completed(argv, stdout=vms_json),
        )
        # Boot A already reached Running:true and is still waiting on `tart ip` with live token.
        _write_sla_ledger(
            paths,
            {
                "vm-starting": {
                    "vm_name": "vm-starting",
                    "pid": os.getpid(),
                    "token": "boot-a-in-flight",
                    "acquired_at": time.time(),
                    "expires_at": time.time() + 120.0,
                }
            },
        )
        driver = MacTartVmDriver(paths=paths, poll_interval=0.01)

        with pytest.raises(FabricError, match="already has an active startup reservation"):
            driver.boot_device("vm-starting")

        # Once Boot A releases its reservation (no active reservation), already_running succeeds!
        _write_sla_ledger(paths, {})
        res = driver.boot_device("vm-starting")
        assert res.ok is True
        assert res.data["lifecycle_transition"] == "already_running"
        assert res.data["did_transition"] is False

    def test_boot_device_post_release_child_exit_fails_without_name_based_stop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R3 #5: child exiting while releasing SLA reservation fails without `tart stop`."""
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        vm_running = False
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
                                "Name": "vm-post-rel",
                                "State": "running" if vm_running else "stopped",
                                "Running": vm_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.55\n")
            if argv[1] == "stop":
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)
        fake_proc = _FakePopen(["tart", "run", "vm-post-rel"])

        def _fake_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running
            vm_running = True
            return fake_proc

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)

        real_release = driver._release_sla_reservation

        def _release_and_kill_child(
            vm_name: str,
            *,
            expected_token: str,
            lock_timeout: float | None = None,
            **kwargs: Any,
        ) -> None:
            real_release(
                vm_name,
                expected_token=expected_token,
                lock_timeout=lock_timeout,
                **kwargs,
            )
            # Simulate the `tart run` child exiting while `_release_sla_reservation` ran!
            fake_proc._returncode = 1

        monkeypatch.setattr(driver, "_release_sla_reservation", _release_and_kill_child)

        res = driver.boot_device("vm-post-rel", boot_timeout=5.0)
        assert res.ok is False
        assert "while releasing SLA reservation" in res.detail
        assert res.data["partial_boot"] is True
        # Ownership was already released -> MUST NOT issue an unfenced name-based `tart stop`!
        assert ["/opt/homebrew/bin/tart", "stop", "vm-post-rel"] not in seen_cmds
        assert _read_sla_ledger(paths)["reservations"] == {}

    def test_boot_device_reservation_release_handoff_is_irrevocable_once_published(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R15 #7: decide rollback BEFORE releasing reservation; publication is irrevocable."""
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        now_box = [2000.0]
        monkeypatch.setattr(mac_tart_vm.time, "monotonic", lambda: now_box[0])

        vm_running = False
        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal vm_running
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-dl-rel",
                                "State": "running" if vm_running else "stopped",
                                "Running": vm_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                # 1.0s still left when entering `_release_sla_reservation`
                now_box[0] = 2009.0
                return _completed(argv, stdout="192.168.64.56\n")
            if argv[1] == "stop":
                vm_running = False
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)
        fake_proc = _FakePopen(["tart", "run", "vm-dl-rel"])

        def _fake_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running
            vm_running = True
            return fake_proc

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)

        # Case 1: Slow ledger write exceeds remaining `boot_timeout` AFTER removing the
        # reservation -> publication is IRREVOCABLE: Boot A returns ok=True without killing
        # `fake_proc` or calling `tart stop`, and Boot B safely adopts `already_running`!
        real_save_ledger = driver._save_sla_ledger
        slow_save_overrun = True

        def _slow_save_after_write(
            reservations: Any,
            *,
            known_stores: Any = None,
        ) -> None:
            real_save_ledger(reservations, known_stores=known_stores)
            if slow_save_overrun and not reservations:
                now_box[0] = 2010.5

        monkeypatch.setattr(driver, "_save_sla_ledger", _slow_save_after_write)
        res_published = driver.boot_device("vm-dl-rel", boot_timeout=10.0)
        assert res_published.ok is True
        assert res_published.data["ip"] == "192.168.64.56"
        assert fake_proc.terminated is False
        assert ["/opt/homebrew/bin/tart", "stop", "vm-dl-rel"] not in seen_cmds
        assert _read_sla_ledger(paths)["reservations"] == {}
        # Boot B immediately observes `already_running` with the live running VM!
        res_adopt = driver.boot_device("vm-dl-rel", boot_timeout=5.0)
        assert res_adopt.ok is True
        assert res_adopt.data["lifecycle_transition"] == "already_running"
        assert fake_proc.terminated is False

        # Case 2: Deadline expires WHILE waiting to acquire `_sla_lock` (BEFORE removing our
        # token from disk!) -> adoption stays blocked until rollback completes, Boot A rolls
        # back safely, stops VM, terminates `fake_proc`, and releases token in `finally:`!
        monkeypatch.setattr(driver, "_save_sla_ledger", real_save_ledger)
        slow_save_overrun = False
        vm_running = False
        seen_cmds.clear()
        now_box[0] = 2000.0

        def _stop_vm_dl_rel() -> None:
            nonlocal vm_running
            vm_running = False

        fake_proc = _FakePopen(["tart", "run", "vm-dl-rel"], on_terminate=_stop_vm_dl_rel)
        real_sla_lock = driver._sla_lock
        lock_calls = 0

        @contextlib.contextmanager
        def _slow_lock_on_release(*, timeout: float | None = None) -> Iterator[None]:
            nonlocal lock_calls
            lock_calls += 1
            with real_sla_lock(timeout=timeout):
                if lock_calls == 3:
                    # Lock wait consumed past the 10.0s boot deadline BEFORE ledger update!
                    now_box[0] = 2010.5
                yield

        monkeypatch.setattr(driver, "_sla_lock", _slow_lock_on_release)
        res_pre_timeout = driver.boot_device("vm-dl-rel", boot_timeout=10.0)
        assert res_pre_timeout.ok is False
        assert "Timed out before releasing SLA reservation" in res_pre_timeout.detail
        assert res_pre_timeout.data["partial_boot"] is True
        assert fake_proc.terminated is True
        assert ["/opt/homebrew/bin/tart", "stop", "vm-dl-rel"] not in seen_cmds
        assert _read_sla_ledger(paths)["reservations"] == {}

        # Case 3: Post-replace dir fsync fails AFTER `atomic_write_bytes` already removed our
        # token from `tart-sla.json` -> publication is IRREVOCABLE: returns ok=True with
        # `release_sync_warning` and NEVER terminates `fake_proc`!
        monkeypatch.setattr(driver, "_sla_lock", real_sla_lock)
        vm_running = False
        seen_cmds.clear()
        now_box[0] = 2000.0
        fake_proc = _FakePopen(["tart", "run", "vm-dl-rel"])
        real_fsync_strict = mac_tart_vm._fsync_dir_strict
        fail_next_release_sync = False

        def _flaky_release_sync(directory: Path) -> None:
            nonlocal fail_next_release_sync
            if fail_next_release_sync:
                fail_next_release_sync = False
                raise OSError(errno.EIO, "simulated post-replace release sync failure")
            real_fsync_strict(directory)

        real_atomic_write = mac_tart_vm.atomic_write_bytes

        def _arm_sync_fail_on_release_write(
            path: Path, data: bytes, *, mode: int | None = None
        ) -> None:
            nonlocal fail_next_release_sync
            real_atomic_write(path, data, mode=mode)
            if path.name == "tart-sla.json" and b'"reservations": {}' in data:
                fail_next_release_sync = True

        monkeypatch.setattr(mac_tart_vm, "_fsync_dir_strict", _flaky_release_sync)
        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", _arm_sync_fail_on_release_write)
        res_sync_warn = driver.boot_device("vm-dl-rel", boot_timeout=10.0)
        assert res_sync_warn.ok is True
        assert "release_sync_warning" in res_sync_warn.data
        assert fake_proc.terminated is False
        assert ["/opt/homebrew/bin/tart", "stop", "vm-dl-rel"] not in seen_cmds
        assert _read_sla_ledger(paths)["reservations"] == {}

        # Case 4a: Pre-replace `atomic_write_bytes` fails during Step A (marker creation) BEFORE
        # publishing `<token>.json` or touching `tart-sla.json` -> token stays on disk blocking
        # adoption with NO marker, so Boot A rolls back safely and cleans up!
        monkeypatch.setattr(mac_tart_vm, "_fsync_dir_strict", real_fsync_strict)
        vm_running = False
        seen_cmds.clear()
        now_box[0] = 2000.0
        fake_proc = _FakePopen(["tart", "run", "vm-dl-rel"], on_terminate=_stop_vm_dl_rel)
        fail_step_a_once = True

        def _fail_step_a_pre_replace(path: Path, data: bytes, *, mode: int | None = None) -> None:
            nonlocal fail_step_a_once
            if fail_step_a_once and path.parent.name == "tart-pending-releases":
                fail_step_a_once = False
                raise OSError(errno.ENOSPC, "simulated Step A pre-replace ENOSPC on marker")
            real_atomic_write(path, data, mode=mode)

        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", _fail_step_a_pre_replace)
        res_pre_fail = driver.boot_device("vm-dl-rel", boot_timeout=10.0)
        assert res_pre_fail.ok is False
        assert res_pre_fail.data["published_live"] is False
        assert res_pre_fail.data["release_outcome"] == "confirmed_not_published"
        assert res_pre_fail.data["partial_boot"] is True
        assert fake_proc.terminated is True
        assert ["/opt/homebrew/bin/tart", "stop", "vm-dl-rel"] not in seen_cmds
        assert _read_sla_ledger(paths)["reservations"] == {}
        marker_dir = paths.home / "fabric" / "tart-pending-releases"
        assert not marker_dir.exists() or list(marker_dir.iterdir()) == []

        # Case 4b (CR R19 #2): Step A ALREADY published `<token>.json`, then Step B ledger
        # `atomic_write_bytes` fails pre-replace -> Step A is the single irrevocable commit
        # point, so Boot A NEVER unlinks `<token>.json` or kills `fake_proc`; retry drains
        # `<token>.json` and observes `already_running`!
        vm_running = False
        seen_cmds.clear()
        now_box[0] = 2000.0
        fake_proc = _FakePopen(["tart", "run", "vm-dl-rel"])
        fail_step_b_once = True

        def _fail_step_b_pre_replace(path: Path, data: bytes, *, mode: int | None = None) -> None:
            nonlocal fail_step_b_once
            if fail_step_b_once and path.name == "tart-sla.json" and b'"reservations": {}' in data:
                fail_step_b_once = False
                raise OSError(errno.ENOSPC, "simulated Step B pre-replace ENOSPC on ledger")
            real_atomic_write(path, data, mode=mode)

        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", _fail_step_b_pre_replace)
        res_step_b_fail = driver.boot_device("vm-dl-rel", boot_timeout=10.0)
        assert res_step_b_fail.ok is False
        assert res_step_b_fail.data["published_live"] is True
        assert res_step_b_fail.data["release_outcome"] == "inconclusive"
        assert fake_proc.terminated is False
        assert ["/opt/homebrew/bin/tart", "stop", "vm-dl-rel"] not in seen_cmds
        assert len(list(marker_dir.glob("*.json"))) == 1
        # Once I/O recovers, retry drains `<token>.json` cleanly and returns `already_running`!
        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", real_atomic_write)
        res_step_b_rec = driver.boot_device("vm-dl-rel", boot_timeout=10.0)
        assert res_step_b_rec.ok is True
        assert res_step_b_rec.data["lifecycle_transition"] == "already_running"
        assert _read_sla_ledger(paths)["reservations"] == {}
        assert list(marker_dir.glob("*.json")) == []

        # Case 5 (CR R16 #2): Slow ledger load/reconcile exceeds `commit_deadline` AFTER
        # acquiring `_sla_lock` -> MUST abort BEFORE writing ledger (token stays intact for
        # rollback, Boot A rolls back safely, and terminates `fake_proc`)!
        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", real_atomic_write)
        vm_running = False
        seen_cmds.clear()
        now_box[0] = 2000.0
        fake_proc = _FakePopen(["tart", "run", "vm-dl-rel"], on_terminate=_stop_vm_dl_rel)
        real_load_ledger = driver._load_and_reconcile_sla_ledger
        load_calls = 0

        def _slow_reconcile_on_release(
            *, now: float
        ) -> tuple[dict[str, dict[str, Any]], list[str], bool]:
            nonlocal load_calls
            load_calls += 1
            res = real_load_ledger(now=now)
            # Call 1 = admission, Call 2 = post-spawn child_pid, Call 3 = release load!
            if load_calls == 3:
                now_box[0] = 2010.5
            return res

        monkeypatch.setattr(driver, "_load_and_reconcile_sla_ledger", _slow_reconcile_on_release)
        res_slow_load = driver.boot_device("vm-dl-rel", boot_timeout=10.0)
        assert res_slow_load.ok is False
        assert "Timed out before releasing SLA reservation" in res_slow_load.detail
        assert res_slow_load.data["partial_boot"] is True
        assert fake_proc.terminated is True
        assert ["/opt/homebrew/bin/tart", "stop", "vm-dl-rel"] not in seen_cmds
        assert _read_sla_ledger(paths)["reservations"] == {}

        # Case 6 (CR R16 #3): Post-replace sync fails AND readback ALSO fails -> INCONCLUSIVE!
        # Publication remains possible, so Boot A MUST NOT terminate `fake_proc` or call
        # `tart stop`, and MUST emit `published_live=True, release_outcome="inconclusive"`!
        monkeypatch.setattr(driver, "_load_and_reconcile_sla_ledger", real_load_ledger)
        vm_running = False
        seen_cmds.clear()
        now_box[0] = 2000.0
        fake_proc = _FakePopen(["tart", "run", "vm-dl-rel"])
        fail_sync_and_readback = False
        fail_next_readback = False

        def _arm_inconclusive_release(path: Path, data: bytes, *, mode: int | None = None) -> None:
            nonlocal fail_sync_and_readback
            real_atomic_write(path, data, mode=mode)
            if path.name == "tart-sla.json" and b'"reservations": {}' in data:
                fail_sync_and_readback = True

        def _fail_sync_then_arm_readback(directory: Path) -> None:
            nonlocal fail_sync_and_readback, fail_next_readback
            if fail_sync_and_readback:
                fail_sync_and_readback = False
                fail_next_readback = True
                raise OSError(errno.EIO, "simulated post-replace sync failure")
            real_fsync_strict(directory)

        def _fail_readback_once(*, now: float) -> tuple[dict[str, dict[str, Any]], list[str], bool]:
            nonlocal fail_next_readback
            if fail_next_readback:
                fail_next_readback = False
                raise FabricError("simulated readback EIO after sync failure")
            return real_load_ledger(now=now)

        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", _arm_inconclusive_release)
        monkeypatch.setattr(mac_tart_vm, "_fsync_dir_strict", _fail_sync_then_arm_readback)
        monkeypatch.setattr(driver, "_load_and_reconcile_sla_ledger", _fail_readback_once)

        res_inconclusive = driver.boot_device("vm-dl-rel", boot_timeout=10.0)
        assert res_inconclusive.ok is False
        assert res_inconclusive.data["published_live"] is True
        assert res_inconclusive.data["release_outcome"] == "inconclusive"
        assert res_inconclusive.data["cleanup_attempted"] is False
        assert res_inconclusive.data["boot_transition"]["published_live"] is True
        assert fake_proc.terminated is False
        assert ["/opt/homebrew/bin/tart", "stop", "vm-dl-rel"] not in seen_cmds
        assert reconcile_boot_ownership(
            driver,
            boot_res=res_inconclusive,
            boot_exc=None,
            created_by_ensure=False,
        ) == (False, False, False, False)

        # Case 7 (CR R16 #3 + #5): KeyboardInterrupt escaping release when publication succeeded
        # OR readback fails (inconclusive) -> MUST NOT kill `fake_proc`, MUST set
        # `boot_transition["published_live"] = True`!
        def _run_ki_subcase(subcase: str) -> None:
            nonlocal vm_running, fake_proc
            monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", real_atomic_write)
            monkeypatch.setattr(mac_tart_vm, "_fsync_dir_strict", real_fsync_strict)
            monkeypatch.setattr(driver, "_load_and_reconcile_sla_ledger", real_load_ledger)
            vm_running = False
            seen_cmds.clear()
            now_box[0] = 2000.0
            fake_proc = _FakePopen(["tart", "run", "vm-dl-rel"])
            ki_armed = False
            ki_raised = False
            fail_ki_readback = subcase == "inconclusive"

            def _arm_ki_write(path: Path, data: bytes, *, mode: int | None = None) -> None:
                nonlocal ki_armed
                real_atomic_write(path, data, mode=mode)
                if path.name == "tart-sla.json" and b'"reservations": {}' in data:
                    ki_armed = True

            def _raise_ki_on_sync(directory: Path) -> None:
                nonlocal ki_armed, ki_raised
                if ki_armed:
                    ki_armed = False
                    ki_raised = True
                    raise KeyboardInterrupt(f"interrupt after replace ({subcase})")
                real_fsync_strict(directory)

            def _maybe_fail_ki_readback(
                *, now: float
            ) -> tuple[dict[str, dict[str, Any]], list[str], bool]:
                nonlocal fail_ki_readback
                if fail_ki_readback and ki_raised:
                    fail_ki_readback = False
                    raise FabricError("simulated readback EIO during interrupt")
                return real_load_ledger(now=now)

            monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", _arm_ki_write)
            monkeypatch.setattr(mac_tart_vm, "_fsync_dir_strict", _raise_ki_on_sync)
            if subcase == "inconclusive":
                monkeypatch.setattr(
                    driver, "_load_and_reconcile_sla_ledger", _maybe_fail_ki_readback
                )

            with pytest.raises(KeyboardInterrupt, match=subcase) as ki_info:
                driver.boot_device("vm-dl-rel", boot_timeout=10.0)
            tr = getattr(ki_info.value, "boot_transition", {})
            assert tr["published_live"] is True
            assert tr["release_outcome"] == subcase
            assert tr["cleanup_attempted"] is False
            assert fake_proc.terminated is False
            assert ["/opt/homebrew/bin/tart", "stop", "vm-dl-rel"] not in seen_cmds
            assert reconcile_boot_ownership(
                driver,
                boot_res=None,
                boot_exc=ki_info.value,
                created_by_ensure=False,
            ) == (False, False, False, False)

        for _subcase in ("published", "inconclusive"):
            _run_ki_subcase(_subcase)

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
        assert res.data["cleanup_succeeded"] is True
        assert ["/opt/homebrew/bin/tart", "stop", "vm-crash"] not in seen_cmds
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
        fake_clock = [100.0]
        spawned = False

        def _fake_monotonic() -> float:
            return fake_clock[0]

        def _fake_sleep(seconds: float) -> None:
            if spawned:
                fake_clock[0] += max(seconds, 0.05)

        monkeypatch.setattr(mac_tart_vm.time, "monotonic", _fake_monotonic)
        monkeypatch.setattr(mac_tart_vm.time, "sleep", _fake_sleep)
        fake_proc = _FakePopen(["tart", "run", "vm-slow"], exit_on_terminate=False)
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)

        def _fake_spawn(_argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal spawned
            spawned = True
            return fake_proc

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)

        res = driver.boot_device("vm-slow", boot_timeout=0.03)
        assert res.ok is False
        assert "Timed out" in res.detail
        assert res.data["partial_boot"] is True
        assert res.data["did_transition"] is True
        assert fake_proc.terminated is True
        assert fake_proc.killed is True
        assert ["/opt/homebrew/bin/tart", "stop", "vm-slow"] not in seen_cmds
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
        assert ["/opt/homebrew/bin/tart", "stop", "vm-badip"] not in seen_cmds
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
        assert ["/opt/homebrew/bin/tart", "stop", "vm-sigint"] not in seen_cmds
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

    def test_failed_resume_after_running_lock_preserves_suspended_session_without_tart_stop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R15 #6: Tart reports Running:true before restore completes; failed resume must
        terminate owned child and preserve saved session without calling `tart stop`."""
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # Part A: Tart takes VM lock (`Running: true`), then saved-state restoration fails
        # during `tart ip` while child is still alive (or exits): cleanup terminates owned
        # child, confirms VM returned to `State: suspended, Running: false`, NEVER calls
        # `tart stop`!
        seen_cmds: list[list[str]] = []
        vm_state = "suspended"
        vm_running = False
        fail_ip = True

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-saved-lock",
                                "State": vm_state,
                                "Running": vm_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                if fail_ip:
                    return _completed(argv, returncode=1, stderr="restore failed before DHCP")
                return _completed(argv, stdout="192.168.64.71\n")
            if argv[1] == "stop":
                raise AssertionError(
                    "tart stop MUST NOT be invoked on a failed resume from suspended state"
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)

        class _SuspendedResumePopen(_FakePopen):
            def terminate(self) -> None:
                nonlocal vm_state, vm_running
                super().terminate()
                # Releasing the owned child frees the VM lock without removing saved state!
                vm_state = "suspended"
                vm_running = False

        resume_proc = _SuspendedResumePopen(["tart", "run", "vm-saved-lock"])

        def _fake_spawn(argv: list[str], **_kw: Any) -> _SuspendedResumePopen:
            nonlocal vm_state, vm_running
            # Tart takes lock -> reports Running: true BEFORE restore finishes!
            vm_state = "running"
            vm_running = True
            return resume_proc

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)

        res_fail = driver.boot_device("vm-saved-lock", boot_timeout=5.0)
        assert res_fail.ok is False
        assert res_fail.data["prior_state"] == "suspended"
        assert res_fail.data["partial_boot"] is True
        assert res_fail.data["cleanup_succeeded"] is True
        assert resume_proc.terminated is True
        assert vm_state == "suspended"
        assert vm_running is False
        assert all(cmd[1] != "stop" for cmd in seen_cmds)
        assert _read_sla_ledger(paths)["reservations"] == {}

        # Part B (Normal success path): Subsequent resume completes cleanly and reports `woken`!
        fail_ip = False
        resume_proc = _SuspendedResumePopen(["tart", "run", "vm-saved-lock"])
        res_ok = driver.boot_device("vm-saved-lock", boot_timeout=5.0)
        assert res_ok.ok is True
        assert res_ok.data["prior_state"] == "suspended"
        assert res_ok.data["lifecycle_transition"] == "woken"
        assert res_ok.data["ip"] == "192.168.64.71"
        assert resume_proc.terminated is False
        assert _read_sla_ledger(paths)["reservations"] == {}

    def test_failed_suspended_resume_with_unconfirmed_inventory_suppresses_topology_stop_rollback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R16 #4: failed suspended resume with failing post-cleanup inventory never triggers
        `apply_topology` rollback `stop_device()` / `tart stop`."""
        tart_home = (tmp_path / "tart-home-susp-topo").resolve()
        (tart_home / "vms").mkdir(parents=True)
        _write_fake_tart_vm_config(tart_home, "vm-susp-topo")
        paths = SimboxPaths(home=tmp_path / "home")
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

        list_calls = 0
        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls
            seen_cmds.append(list(argv))
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            if argv[1] == "--version":
                return _completed(argv, stdout="2.24.0\n")
            if argv[1] == "list":
                list_calls += 1
                # Calls: 1=probe, 2=ensure, 3=boot admission -> suspended;
                # Call 4=post-cleanup inventory inside `_cleanup_failed_boot` -> FAILS!
                if list_calls >= 4:
                    return _completed(argv, returncode=1, stderr="transient tart list failure")
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-susp-topo",
                                "State": "suspended",
                                "Running": False,
                            }
                        ]
                    ),
                )
            if argv[1] == "stop":
                raise AssertionError(
                    "apply_topology rollback MUST NOT invoke tart stop on failed suspended resume"
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, tart_home=tart_home, poll_interval=0.005)
        monkeypatch.setattr(
            driver,
            "_spawn_tart_run",
            lambda argv, **_kw: _FakePopen(argv, poll_sequence=[1]),
        )
        stop_calls: list[str] = []
        real_stop = driver.stop_device

        def _spy_stop(device_name: str, *, dry_run: bool = False) -> Any:
            stop_calls.append(device_name)
            return real_stop(device_name, dry_run=dry_run)

        monkeypatch.setattr(driver, "stop_device", _spy_stop)

        registry = DriverRegistry()
        registry.register(driver)
        spec = SimboxProjectSpec(
            project_name="tart-susp-rollback",
            devices=(
                DeviceSpec(
                    name="vm-susp-topo",
                    platform="macos",
                    preset="macos-26-base",
                    backend=BackendKind.MAC_TART_VM,
                ),
            ),
        )
        apply_res = apply_topology(
            spec,
            paths=paths,
            registry=registry,
            record_provenance=False,
        )
        assert apply_res.ok is False
        boot_results = [r for r in apply_res.results if r.action == "boot-device"]
        assert len(boot_results) == 1
        assert boot_results[0].data["cleanup_succeeded"] is False
        assert boot_results[0].data["preserve_saved_state"] is True
        assert boot_results[0].data["boot_transition"]["preserve_saved_state"] is True
        assert stop_calls == []
        assert all(cmd[1] != "stop" for cmd in seen_cmds)
        assert reconcile_boot_ownership(
            driver,
            boot_res=boot_results[0],
            boot_exc=None,
            created_by_ensure=False,
        ) == (False, False, False, False)

    def test_interrupted_boot_after_publication_suppresses_topology_stop_rollback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R16 #5: KeyboardInterrupt after publication/inconclusive release never triggers
        `apply_topology` rollback `stop_device()` / `tart stop`."""
        tart_home = (tmp_path / "tart-home-pub-ki").resolve()
        (tart_home / "vms").mkdir(parents=True)
        _write_fake_tart_vm_config(tart_home, "vm-pub-ki")
        paths = SimboxPaths(home=tmp_path / "home")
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

        vm_running = False
        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            if argv[1] == "--version":
                return _completed(argv, stdout="2.24.0\n")
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-pub-ki",
                                "State": "running" if vm_running else "stopped",
                                "Running": vm_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.99\n")
            if argv[1] == "stop":
                raise AssertionError(
                    "apply_topology rollback MUST NOT stop a VM after release publication!"
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, tart_home=tart_home, poll_interval=0.005)
        live_proc = _FakePopen(["tart", "run", "vm-pub-ki"])

        def _fake_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running
            vm_running = True
            return live_proc

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)

        real_atomic_write = mac_tart_vm.atomic_write_bytes
        real_fsync_strict = mac_tart_vm._fsync_dir_strict
        ki_armed = False

        def _arm_ki_after_release(path: Path, data: bytes, *, mode: int | None = None) -> None:
            nonlocal ki_armed
            real_atomic_write(path, data, mode=mode)
            if path.name == "tart-sla.json" and b'"reservations": {}' in data:
                ki_armed = True

        def _raise_ki_after_release(directory: Path) -> None:
            nonlocal ki_armed
            if ki_armed:
                ki_armed = False
                raise KeyboardInterrupt("interrupted right after publication")
            real_fsync_strict(directory)

        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", _arm_ki_after_release)
        monkeypatch.setattr(mac_tart_vm, "_fsync_dir_strict", _raise_ki_after_release)

        stop_calls: list[str] = []
        monkeypatch.setattr(
            driver,
            "stop_device",
            lambda name, **_kw: (
                stop_calls.append(name),
                AssertionError("stop_device must not be called after publication"),
            ),
        )

        registry = DriverRegistry()
        registry.register(driver)
        spec = SimboxProjectSpec(
            project_name="tart-pub-ki-proj",
            devices=(
                DeviceSpec(
                    name="vm-pub-ki",
                    platform="macos",
                    preset="macos-26-base",
                    backend=BackendKind.MAC_TART_VM,
                ),
            ),
        )
        with pytest.raises(KeyboardInterrupt, match="interrupted right after publication"):
            apply_topology(
                spec,
                paths=paths,
                registry=registry,
                record_provenance=False,
            )
        assert live_proc.terminated is False
        assert stop_calls == []
        assert all(cmd[1] != "stop" for cmd in seen_cmds)

    def test_published_release_veto_persists_even_when_original_child_exits(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R17 #1: once release is published, rollback stop veto stays True even if original
        child already exited (preventing topology from stopping a replacement Boot B)."""
        tart_home = (tmp_path / "tart-home-pub-dead-child").resolve()
        (tart_home / "vms").mkdir(parents=True)
        _write_fake_tart_vm_config(tart_home, "vm-pub-dead")
        paths = SimboxPaths(home=tmp_path / "home")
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

        vm_running = False
        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            if argv[1] == "--version":
                return _completed(argv, stdout="2.24.0\n")
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-pub-dead",
                                "State": "running" if vm_running else "stopped",
                                "Running": vm_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.93\n")
            if argv[1] == "stop":
                raise AssertionError(
                    "topology rollback MUST NOT invoke tart stop after release publication"
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, tart_home=tart_home, poll_interval=0.005)
        dying_proc = _FakePopen(["tart", "run", "vm-pub-dead"])

        def _fake_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running
            vm_running = True
            return dying_proc

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)
        real_release = driver._release_sla_reservation

        def _release_exit_and_interrupt(
            vm_name: str,
            *,
            expected_token: str,
            lock_timeout: float | None = None,
            **kwargs: Any,
        ) -> str | None:
            real_release(
                vm_name,
                expected_token=expected_token,
                lock_timeout=lock_timeout,
                **kwargs,
            )
            # Child dies AND interrupt hits right after reservation removal!
            dying_proc._returncode = 1
            raise KeyboardInterrupt("interrupted after release with dead child")

        monkeypatch.setattr(driver, "_release_sla_reservation", _release_exit_and_interrupt)

        stop_calls: list[str] = []
        monkeypatch.setattr(driver, "stop_device", lambda name, **_kw: stop_calls.append(name))

        registry = DriverRegistry()
        registry.register(driver)
        spec = SimboxProjectSpec(
            project_name="tart-pub-dead-proj",
            devices=(
                DeviceSpec(
                    name="vm-pub-dead",
                    platform="macos",
                    preset="macos-26-base",
                    backend=BackendKind.MAC_TART_VM,
                ),
            ),
        )
        with pytest.raises(KeyboardInterrupt, match="dead child") as ki_info:
            apply_topology(spec, paths=paths, registry=registry, record_provenance=False)
        tr = getattr(ki_info.value, "boot_transition", {})
        assert tr["published_live"] is True
        assert tr["release_outcome"] == "published"
        assert stop_calls == []
        assert all(cmd[1] != "stop" for cmd in seen_cmds)

    def test_inconclusive_release_with_token_still_on_disk_recovers_on_retry_without_killing_vm(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R17 #2: pre-replace write + readback failure leaves token on disk & child alive;
        retrying once I/O recovers finishes handoff for that exact token -> already_running."""
        paths = SimboxPaths(home=tmp_path / "home")
        store = (tmp_path / "store-r17-2").resolve()
        store.mkdir()
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        vm_running = False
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
                                "Name": "vm-inc-retry",
                                "State": "running" if vm_running else "stopped",
                                "Running": vm_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.94\n")
            if argv[1] == "stop":
                raise AssertionError("inconclusive release must NEVER invoke tart stop")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        live_proc = _FakePopen(["tart", "run", "vm-inc-retry"])

        def _fake_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running
            vm_running = True
            return live_proc

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)

        real_atomic_write = mac_tart_vm.atomic_write_bytes
        real_load_ledger = driver._load_and_reconcile_sla_ledger
        fail_pre_replace = True
        fail_readback = False

        def _fail_release_pre_replace(path: Path, data: bytes, *, mode: int | None = None) -> None:
            nonlocal fail_pre_replace, fail_readback
            if fail_pre_replace and path.name == "tart-sla.json" and b'"reservations": {}' in data:
                fail_pre_replace = False
                fail_readback = True
                # Fail BEFORE replacing `tart-sla.json` so our token REMAINS on disk!
                raise OSError(errno.ENOSPC, "simulated pre-replace ENOSPC")
            real_atomic_write(path, data, mode=mode)

        def _fail_readback_once(*, now: float) -> tuple[dict[str, dict[str, Any]], list[str], bool]:
            nonlocal fail_readback
            if fail_readback:
                fail_readback = False
                raise FabricError("simulated transient readback EIO")
            return real_load_ledger(now=now)

        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", _fail_release_pre_replace)
        monkeypatch.setattr(driver, "_load_and_reconcile_sla_ledger", _fail_readback_once)

        res_inc = driver.boot_device("vm-inc-retry", boot_timeout=10.0)
        assert res_inc.ok is False
        assert res_inc.data["published_live"] is True
        assert res_inc.data["release_outcome"] == "inconclusive"
        assert live_proc.terminated is False
        assert all(cmd[1] != "stop" for cmd in seen_cmds)
        # Startup token is STILL on disk in `tart-sla.json` AND durable marker exists on disk!
        res_key = driver._sla_reservation_key("vm-inc-retry")
        ledger_res = _read_sla_ledger(paths)["reservations"]
        assert res_key in ledger_res
        stuck_token = str(ledger_res[res_key]["token"])
        marker_path = paths.home / "fabric" / "tart-pending-releases" / f"{stuck_token}.json"
        assert marker_path.is_file()
        assert stat.S_IMODE(os.stat(marker_path).st_mode) == 0o600
        marker_doc = json.loads(marker_path.read_text(encoding="utf-8"))
        assert marker_doc["schema_version"] == 1
        assert marker_doc["token"] == stuck_token

        # CR R18 #1 + CR R19 #7: Verify a GENUINELY FRESH, ISOLATED (`-I`, minimal env) CLI
        # PROCESS (zero in-memory state, no inherited PYTHONPATH/sitecustomize) drains the
        # durable `<token>.json` marker once I/O recovers and observes `already_running`!
        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", real_atomic_write)
        monkeypatch.setattr(driver, "_load_and_reconcile_sla_ledger", real_load_ledger)
        with mac_tart_vm._PROCESS_PENDING_RELEASE_LOCK:
            mac_tart_vm._PROCESS_PENDING_RELEASE_TOKENS.clear()

        child_out = _run_isolated_tart_recovery_subprocess(
            tmp_path,
            simbox_home=paths.home,
            tart_home=store,
            vm_name="vm-inc-retry",
            running=True,
        )
        assert child_out["ok"] is True
        assert child_out["lt"] == "already_running"
        assert live_proc.terminated is False
        assert _read_sla_ledger(paths)["reservations"] == {}
        assert not marker_path.exists()

        # Inverse control (CR R18 #1): a boot that fails BEFORE Step A (lock timeout while still
        # eligible to roll back) MUST NOT write a durable marker or become drainable!
        paths_rb = SimboxPaths(home=tmp_path / "home-rb-no-marker")
        store_rb = (tmp_path / "store-rb-no-marker").resolve()
        store_rb.mkdir()
        vm_rb_running = False

        def _fake_run_rb(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal vm_rb_running
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-rb-pre",
                                "State": "running" if vm_rb_running else "stopped",
                                "Running": vm_rb_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.96\n")
            if argv[1] == "stop":
                vm_rb_running = False
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_rb)
        drv_rb = MacTartVmDriver(paths=paths_rb, tart_home=store_rb, poll_interval=0.005)

        def _stop_rb() -> None:
            nonlocal vm_rb_running
            vm_rb_running = False

        rb_proc = _FakePopen(["tart", "run", "vm-rb-pre"], on_terminate=_stop_rb)

        def _spawn_rb(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_rb_running
            vm_rb_running = True
            return rb_proc

        monkeypatch.setattr(drv_rb, "_spawn_tart_run", _spawn_rb)
        real_rb_lock = drv_rb._sla_lock
        rb_lock_idx = 0

        @contextlib.contextmanager
        def _fail_release_lock_wait(*, timeout: float | None = None) -> Iterator[None]:
            nonlocal rb_lock_idx
            rb_lock_idx += 1
            if rb_lock_idx == 3:
                # While Boot A is blocked waiting for lock BEFORE Step A: NO durable marker AND
                # NO in-memory pending-release token may exist!
                marker_dir = paths_rb.home / "fabric" / "tart-pending-releases"
                assert not marker_dir.exists() or list(marker_dir.iterdir()) == []
                assert drv_rb._pending_release_tokens == {}
                raise FabricError("Timed out waiting for SLA lock before Step A")
            with real_rb_lock(timeout=timeout):
                yield

        monkeypatch.setattr(drv_rb, "_sla_lock", _fail_release_lock_wait)
        res_rb = drv_rb.boot_device("vm-rb-pre", boot_timeout=10.0)
        assert res_rb.ok is False
        assert res_rb.data["published_live"] is False
        assert res_rb.data["release_outcome"] == "confirmed_not_published"
        assert rb_proc.terminated is True
        assert _read_sla_ledger(paths_rb)["reservations"] == {}

    def test_release_error_checks_ledger_and_never_kills_child_if_token_was_drained(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R18 #3: release error path MUST verify in `tart-sla.json` that our token is still
        held before allowing rollback/child termination; if drained, set stop veto & skip kill."""
        paths = SimboxPaths(home=tmp_path / "home")
        store = (tmp_path / "store-r18-3").resolve()
        store.mkdir()
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        vm_running = False
        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal vm_running
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-drain-race",
                                "State": "running" if vm_running else "stopped",
                                "Running": vm_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.97\n")
            if argv[1] == "stop":
                vm_running = False
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)

        # Part A: Token is drained from `tart-sla.json` while Boot A's release lock wait times
        # out -> classifier checks the ledger, sees token is GONE, sets `published_live=True`,
        # does NOT kill `live_proc`, and does NOT call `tart stop`!
        live_proc = _FakePopen(["tart", "run", "vm-drain-race"])

        def _fake_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running
            vm_running = True
            return live_proc

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)
        real_sla_lock = driver._sla_lock
        lock_calls = 0

        @contextlib.contextmanager
        def _drain_then_timeout_on_release(*, timeout: float | None = None) -> Iterator[None]:
            nonlocal lock_calls
            lock_calls += 1
            if lock_calls == 3:
                # Simulate Boot B draining Boot A's token from `tart-sla.json` right as Boot A's
                # release lock acquisition times out!
                with real_sla_lock(timeout=timeout):
                    driver._save_sla_ledger({}, known_stores=[str(store)])
                raise FabricError("Timed out waiting for SLA lock during release")
            with real_sla_lock(timeout=timeout):
                yield

        monkeypatch.setattr(driver, "_sla_lock", _drain_then_timeout_on_release)
        res_drained = driver.boot_device("vm-drain-race", boot_timeout=10.0)
        assert res_drained.ok is False
        assert res_drained.data["published_live"] is True
        assert res_drained.data["release_outcome"] == "published"
        assert res_drained.data["cleanup_attempted"] is False
        assert res_drained.data["boot_transition"]["published_live"] is True
        assert live_proc.terminated is False
        assert ["/opt/homebrew/bin/tart", "stop", "vm-drain-race"] not in seen_cmds
        assert reconcile_boot_ownership(
            driver,
            boot_res=res_drained,
            boot_exc=None,
            created_by_ensure=False,
        ) == (False, False, False, False)

        # Part B (Inverse control): Boot A's token IS still confirmed in `tart-sla.json` and NO
        # handoff marker exists when release lock times out -> rollback DOES terminate owned child!
        vm_running = False
        seen_cmds.clear()
        lock_calls = 0

        def _stop_ctrl() -> None:
            nonlocal vm_running
            vm_running = False

        ctrl_proc = _FakePopen(["tart", "run", "vm-drain-race"], on_terminate=_stop_ctrl)

        def _spawn_ctrl(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running
            vm_running = True
            return ctrl_proc

        @contextlib.contextmanager
        def _timeout_without_drain(*, timeout: float | None = None) -> Iterator[None]:
            nonlocal lock_calls
            lock_calls += 1
            if lock_calls == 3:
                raise FabricError("Timed out waiting for SLA lock during release")
            with real_sla_lock(timeout=timeout):
                yield

        monkeypatch.setattr(driver, "_spawn_tart_run", _spawn_ctrl)
        monkeypatch.setattr(driver, "_sla_lock", _timeout_without_drain)
        res_ctrl = driver.boot_device("vm-drain-race", boot_timeout=10.0)
        assert res_ctrl.ok is False
        assert res_ctrl.data["published_live"] is False
        assert res_ctrl.data["release_outcome"] == "confirmed_not_published"
        assert res_ctrl.data["partial_boot"] is True
        assert ctrl_proc.terminated is True
        assert ["/opt/homebrew/bin/tart", "stop", "vm-drain-race"] not in seen_cmds
        assert _read_sla_ledger(paths)["reservations"] == {}

    def test_step_b_failure_preserves_marker_for_fresh_isolated_cli_recovery(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R19 #2: once Step A publishes `<token>.json`, Step B ledger failure NEVER
        unlinks/cancels `<token>.json` — a fresh `-I` CLI process drains it once I/O recovers."""
        paths = SimboxPaths(home=tmp_path / "home-r19-2")
        store = (tmp_path / "store-r19-2").resolve()
        store.mkdir()
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        vm_running = False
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
                                "Name": "vm-r19-2",
                                "State": "running" if vm_running else "stopped",
                                "Running": vm_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.101\n")
            if argv[1] == "stop":
                raise AssertionError("Step B failure after Step A commit must NEVER call tart stop")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        live_proc = _FakePopen(["tart", "run", "vm-r19-2"])

        def _fake_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running
            vm_running = True
            return live_proc

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)

        real_atomic_write = mac_tart_vm.atomic_write_bytes
        fail_step_b_once = True

        def _fail_step_b_only(path: Path, data: bytes, *, mode: int | None = None) -> None:
            nonlocal fail_step_b_once
            if fail_step_b_once and path.name == "tart-sla.json" and b'"reservations": {}' in data:
                fail_step_b_once = False
                raise OSError(errno.ENOSPC, "simulated Step B pre-replace ENOSPC")
            real_atomic_write(path, data, mode=mode)

        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", _fail_step_b_only)
        res = driver.boot_device("vm-r19-2", boot_timeout=10.0)
        assert res.ok is False
        assert res.data["published_live"] is True
        assert res.data["release_outcome"] == "inconclusive"
        assert res.data["cleanup_attempted"] is False
        assert live_proc.terminated is False
        assert all(cmd[1] != "stop" for cmd in seen_cmds)

        # Readback SUCCEEDED confirming token is still in `tart-sla.json`, yet Step A's marker
        # MUST remain intact on disk (NEVER canceled/unlinked!) with `step_a_commit`.
        res_key = driver._sla_reservation_key("vm-r19-2")
        ledger_res = _read_sla_ledger(paths)["reservations"]
        assert res_key in ledger_res
        stuck_token = str(ledger_res[res_key]["token"])
        marker_path = paths.home / "fabric" / "tart-pending-releases" / f"{stuck_token}.json"
        assert marker_path.is_file()
        marker_doc = json.loads(marker_path.read_text(encoding="utf-8"))
        assert marker_doc["token"] == stuck_token
        assert marker_doc["handoff_stage"] == "step_a_commit"

        # Clear all in-memory state and recover from a genuinely fresh isolated CLI subprocess.
        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", real_atomic_write)
        with mac_tart_vm._PROCESS_PENDING_RELEASE_LOCK:
            mac_tart_vm._PROCESS_PENDING_RELEASE_TOKENS.clear()
        child_out = _run_isolated_tart_recovery_subprocess(
            tmp_path,
            simbox_home=paths.home,
            tart_home=store,
            vm_name="vm-r19-2",
            running=True,
            bin_dir_name="fake-tart-bin-r19-2",
        )
        assert child_out["ok"] is True
        assert child_out["lt"] == "already_running"
        assert live_proc.terminated is False
        assert _read_sla_ledger(paths)["reservations"] == {}
        assert not marker_path.exists()

    def test_inspect_reservation_discards_in_memory_pending_token_atomically_under_sla_lock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R19 #3: confirming `confirmed_not_published` discards any in-memory pending token
        atomically under `_sla_lock` so a sibling boot cannot drain the reservation in the gap."""
        paths = SimboxPaths(home=tmp_path / "home-r19-3")
        store = (tmp_path / "store-r19-3").resolve()
        store.mkdir()
        driver = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        sibling = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)

        store_fs_id = mac_tart_vm._stat_store_fs_identity(store)
        token = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
        res_key = driver._sla_reservation_key("vm-r19-3", tart_home=store, store_fs_id=store_fs_id)
        now = time.time()
        _write_sla_ledger(
            paths,
            {
                res_key: {
                    "vm_name": "vm-r19-3",
                    "pid": os.getpid(),
                    "token": token,
                    "tart_home": str(store),
                    "store_dev": store_fs_id[0] if store_fs_id else None,
                    "store_ino": store_fs_id[1] if store_fs_id else None,
                    "acquired_at": now,
                    "expires_at": now + 60.0,
                }
            },
        )
        # Register `token` in BOTH driver and process-global in-memory pending-release sets
        # (no durable marker on disk).
        driver._add_pending_release_token(token)

        real_sla_lock = driver._sla_lock
        sibling_ran = False
        sibling_saw_token_before_drain: bool | None = None

        @contextlib.contextmanager
        def _race_sibling_on_lock_release(*, timeout: float | None = None) -> Iterator[None]:
            nonlocal sibling_ran, sibling_saw_token_before_drain
            with real_sla_lock(timeout=timeout):
                yield
            # IMMEDIATELY after `_inspect_sla_reservation_state` releases `_sla_lock` (and
            # BEFORE its return value reaches the caller!), run sibling drain under `_sla_lock`!
            if not sibling_ran:
                sibling_ran = True
                with sibling._sla_lock(timeout=5.0):
                    active, known, mutated = sibling._load_and_reconcile_sla_ledger(now=time.time())
                    sibling_saw_token_before_drain = res_key in active
                    sibling._finish_pending_release_tokens(
                        active, known_stores=known, mutated=mutated
                    )

        monkeypatch.setattr(driver, "_sla_lock", _race_sibling_on_lock_release)
        outcome = driver._inspect_sla_reservation_state(
            "vm-r19-3",
            expected_token=token,
            tart_home=store,
            store_fs_id=store_fs_id,
            extend_lease_for_cleanup=True,
        )
        assert outcome == "confirmed_not_published"
        assert sibling_ran is True
        assert sibling_saw_token_before_drain is True
        # Because `token` was discarded BEFORE releasing `_sla_lock`, sibling drain MUST NOT have
        # removed the reservation from `tart-sla.json`!
        assert res_key in _read_sla_ledger(paths)["reservations"]
        assert token not in driver._pending_release_tokens

        # Inverse control: if the sibling ALREADY drained `token` BEFORE inspection acquired
        # `_sla_lock`, inspection MUST report `published` (never `confirmed_not_published`)!
        monkeypatch.setattr(driver, "_sla_lock", real_sla_lock)
        driver._add_pending_release_token(token)
        with sibling._sla_lock(timeout=5.0):
            active, known, mutated = sibling._load_and_reconcile_sla_ledger(now=time.time())
            sibling._finish_pending_release_tokens(active, known_stores=known, mutated=mutated)
        assert _read_sla_ledger(paths)["reservations"] == {}
        outcome_after = driver._inspect_sla_reservation_state(
            "vm-r19-3",
            expected_token=token,
            tart_home=store,
            store_fs_id=store_fs_id,
            extend_lease_for_cleanup=True,
        )
        assert outcome_after == "published"

    def test_double_lock_timeout_before_step_a_preserves_live_child_and_recovers_in_fresh_cli(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R19 #4: double lock timeout (both release AND ownership readback time out before
        Step A) leaves live child untouched AND writes a token-scoped durable handoff marker so
        a fresh `-I` CLI process drains that exact token once contention clears."""
        paths = SimboxPaths(home=tmp_path / "home-r19-4")
        store = (tmp_path / "store-r19-4").resolve()
        store.mkdir()
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        vm_running = False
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
                                "Name": "vm-r19-4",
                                "State": "running" if vm_running else "stopped",
                                "Running": vm_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.104\n")
            if argv[1] == "stop":
                raise AssertionError("double lock timeout must NEVER authorize tart stop")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        live_proc = _FakePopen(["tart", "run", "vm-r19-4"])

        def _fake_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running
            vm_running = True
            return live_proc

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)
        real_sla_lock = driver._sla_lock
        lock_calls = 0

        @contextlib.contextmanager
        def _double_lock_timeout(*, timeout: float | None = None) -> Iterator[None]:
            nonlocal lock_calls
            lock_calls += 1
            # Call 1 = admission, Call 2 = child_pid update,
            # Call 3 = release attempt (before Step A), Call 4 = ownership readback!
            if lock_calls in (3, 4):
                raise FabricError(f"Simulated SLA lock contention timeout on call {lock_calls}")
            with real_sla_lock(timeout=timeout):
                yield

        monkeypatch.setattr(driver, "_sla_lock", _double_lock_timeout)
        res = driver.boot_device("vm-r19-4", boot_timeout=10.0)
        assert lock_calls == 4
        assert res.ok is False
        assert res.data["published_live"] is True
        assert res.data["release_outcome"] == "inconclusive"
        assert res.data["cleanup_attempted"] is False
        assert res.data["boot_transition"]["published_live"] is True
        assert live_proc.terminated is False
        assert all(cmd[1] != "stop" for cmd in seen_cmds)
        assert reconcile_boot_ownership(
            driver,
            boot_res=res,
            boot_exc=None,
            created_by_ensure=False,
        ) == (False, False, False, False)

        # Reservation is STILL in `tart-sla.json`, and durable marker is persisted on disk
        # distinctly marked `pre_step_a_readback_inconclusive` (not `step_a_commit`)!
        res_key = driver._sla_reservation_key("vm-r19-4")
        ledger_res = _read_sla_ledger(paths)["reservations"]
        assert res_key in ledger_res
        stuck_token = str(ledger_res[res_key]["token"])
        marker_path = paths.home / "fabric" / "tart-pending-releases" / f"{stuck_token}.json"
        assert marker_path.is_file()
        assert stat.S_IMODE(os.stat(marker_path).st_mode) == 0o600
        marker_doc = json.loads(marker_path.read_text(encoding="utf-8"))
        assert marker_doc["token"] == stuck_token
        assert marker_doc["handoff_stage"] == "pre_step_a_readback_inconclusive"

        # Sibling safety check: if Boot B already replaced the reservation with a DIFFERENT token,
        # draining Boot A's marker MUST NOT remove Boot B's token (only prunes the orphan marker)!
        paths_iso = SimboxPaths(home=tmp_path / "home-r19-4-other-token")
        drv_iso = MacTartVmDriver(paths=paths_iso, tart_home=store, poll_interval=0.005)
        store_fs_id = mac_tart_vm._stat_store_fs_identity(store)
        other_token = "f0e1d2c3b4a5968778695a4b3c2d1e0f"
        other_key = drv_iso._sla_reservation_key(
            "vm-r19-4", tart_home=store, store_fs_id=store_fs_id
        )
        now = time.time()
        _write_sla_ledger(
            paths_iso,
            {
                other_key: {
                    "vm_name": "vm-r19-4",
                    "pid": os.getpid(),
                    "token": other_token,
                    "tart_home": str(store),
                    "store_dev": store_fs_id[0] if store_fs_id else None,
                    "store_ino": store_fs_id[1] if store_fs_id else None,
                    "acquired_at": now,
                    "expires_at": now + 60.0,
                }
            },
        )
        orphan_marker = drv_iso._write_pending_release_marker(
            stuck_token,
            vm_name="vm-r19-4",
            tart_home=str(store),
            store_fs_id=store_fs_id,
            handoff_stage="pre_step_a_readback_inconclusive",
        )
        with drv_iso._sla_lock(timeout=5.0):
            act, known, mut = drv_iso._load_and_reconcile_sla_ledger(now=time.time())
            drv_iso._finish_pending_release_tokens(act, known_stores=known, mutated=mut)
        assert not orphan_marker.exists()
        assert _read_sla_ledger(paths_iso)["reservations"][other_key]["token"] == other_token

        # Once lock contention clears on `paths`, a genuinely fresh `-I` isolated CLI process
        # drains `stuck_token`, removes `<token>.json`, and returns `already_running`!
        with mac_tart_vm._PROCESS_PENDING_RELEASE_LOCK:
            mac_tart_vm._PROCESS_PENDING_RELEASE_TOKENS.clear()
        child_out = _run_isolated_tart_recovery_subprocess(
            tmp_path,
            simbox_home=paths.home,
            tart_home=store,
            vm_name="vm-r19-4",
            running=True,
            bin_dir_name="fake-tart-bin-r19-4",
        )
        assert child_out["ok"] is True
        assert child_out["lt"] == "already_running"
        assert live_proc.terminated is False
        assert _read_sla_ledger(paths)["reservations"] == {}
        assert not marker_path.exists()

    def test_rollback_flock_fence_blocks_adoption_across_unbounded_host_sleep(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R20 #1: non-expiring kernel `flock` rollback fence protects a rolling-back VM
        against adoption, duplicate boot, and SLA eviction across a 10-hour host sleep."""
        paths = SimboxPaths(home=tmp_path / "home-r20-1")
        store = (tmp_path / "store-r20-1").resolve()
        store.mkdir()
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # Controlled wall-clock `time.time()` to simulate a 10-hour host sleep!
        wall_clock = [1_700_000_000.0]
        monkeypatch.setattr(mac_tart_vm.time, "time", lambda: wall_clock[0])

        vm_state = {"vm-r20-1": False, "vm-other-running": True, "vm-third": False}
        stop_calls: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": name,
                                "State": "running" if running else "stopped",
                                "Running": running,
                            }
                            for name, running in vm_state.items()
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.111\n")
            if argv[1] == "stop":
                stop_calls.append(list(argv))
                vm_state[argv[2]] = False
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver_a = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        driver_b = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)

        proc_a = _FakePopen(
            ["tart", "run", "vm-r20-1"],
            on_terminate=lambda: vm_state.__setitem__("vm-r20-1", False),
        )

        def _spawn_a(argv: list[str], **_kw: Any) -> _FakePopen:
            vm_state["vm-r20-1"] = True
            return proc_a

        monkeypatch.setattr(driver_a, "_spawn_tart_run", _spawn_a)

        # Trigger release failure BEFORE Step A on lock call #3 so Boot A enters
        # `_inspect_sla_reservation_state` -> acquires kernel `flock` rollback fence &
        # marks `rolling_back=True` -> then pauses BEFORE `_cleanup_failed_boot`!
        real_a_lock = driver_a._sla_lock
        a_lock_calls = 0

        @contextlib.contextmanager
        def _fail_release_lock_once(*, timeout: float | None = None) -> Iterator[None]:
            nonlocal a_lock_calls
            a_lock_calls += 1
            if a_lock_calls == 3:
                raise FabricError("Simulated lock contention timeout before Step A")
            with real_a_lock(timeout=timeout):
                yield

        monkeypatch.setattr(driver_a, "_sla_lock", _fail_release_lock_once)

        entered_cleanup = threading.Event()
        resume_cleanup = threading.Event()
        real_cleanup = driver_a._cleanup_failed_boot

        def _stall_before_cleanup(*args: Any, **kwargs: Any) -> bool:
            entered_cleanup.set()
            assert resume_cleanup.wait(timeout=5.0)
            return real_cleanup(*args, **kwargs)

        monkeypatch.setattr(driver_a, "_cleanup_failed_boot", _stall_before_cleanup)

        res_a_holder: list[Any] = []
        t_a = threading.Thread(
            target=lambda: res_a_holder.append(driver_a.boot_device("vm-r20-1", boot_timeout=10.0))
        )
        t_a.start()
        try:
            assert entered_cleanup.wait(timeout=5.0)

            # Simulate a 10-hour host sleep (36,000s past `expires_at`) while Boot A holds the
            # rollback fence and has not yet terminated `proc_a`!
            wall_clock[0] += 36_000.0
            assert vm_state["vm-r20-1"] is True
            assert proc_a.terminated is False

            # `_load_and_reconcile_sla_ledger` MUST retain Boot A's `rolling_back` reservation
            # regardless of wall-clock `expires_at` while the kernel fence is held!
            res_key = driver_a._sla_reservation_key("vm-r20-1")
            with driver_b._sla_lock(timeout=5.0):
                active_after_sleep, _, _ = driver_b._load_and_reconcile_sla_ledger(
                    now=wall_clock[0]
                )
            assert res_key in active_after_sleep
            assert active_after_sleep[res_key].get("rolling_back") is True

            # Boot B MUST be rejected with FabricError (NEVER adopting `already_running`!)
            # while inventory reports Boot A as running.
            with pytest.raises(FabricError, match="active startup rollback in progress"):
                driver_b.boot_device("vm-r20-1", boot_timeout=5.0)

            # CR R21 #6: Make the 2-VM SLA cap assertion depend strictly on Boot A's
            # `rolling_back` reservation (NOT live `tart list`!): report Boot A as stopped
            # (`running: False`) so ONLY 1 other VM (`vm-other-running`) is running in inventory
            # while Boot A's child and rollback fence stay live, then assert the 3rd boot is
            # still rejected at the 2-VM cap!
            vm_state["vm-r20-1"] = False
            try:
                with pytest.raises(FabricError, match="at most 2 concurrent macOS VMs"):
                    driver_b.boot_device("vm-third", boot_timeout=5.0)
            finally:
                vm_state["vm-r20-1"] = True
        finally:
            # Resume Boot A: terminates & reaps `proc_a`, stops VM, clears reservation, frees fence!
            resume_cleanup.set()
            t_a.join(timeout=5.0)
        assert len(res_a_holder) == 1
        assert res_a_holder[0].ok is False
        assert res_a_holder[0].data["release_outcome"] == "confirmed_not_published"
        assert proc_a.terminated is True
        assert stop_calls == []
        assert _read_sla_ledger(paths)["reservations"] == {}

        # Once Boot A finishes and releases the kernel fence, Boot C boots `vm-r20-1` cleanly!
        proc_c = _FakePopen(["tart", "run", "vm-r20-1"])

        def _spawn_c(argv: list[str], **_kw: Any) -> _FakePopen:
            vm_state["vm-r20-1"] = True
            return proc_c

        monkeypatch.setattr(driver_b, "_spawn_tart_run", _spawn_c)
        res_c = driver_b.boot_device("vm-r20-1", boot_timeout=10.0)
        assert res_c.ok is True
        assert res_c.data["lifecycle_transition"] == "started"
        assert _read_sla_ledger(paths)["reservations"] == {}

        # Defense-in-depth inverse control: if `_cleanup_failed_boot` is entered AFTER our
        # reservation was lost with NO replacement reservation in `tart-sla.json`, it MUST NOT
        # terminate a live `proc` or call `tart stop` (a sibling may have adopted the VM!).
        stop_calls.clear()
        orphan_live_proc = _FakePopen(["tart", "run", "vm-r20-1"])
        lost_owner_id = "expired-lost-id-0123456789abcdef"
        cleaned = driver_b._cleanup_failed_boot(
            "/opt/homebrew/bin/tart",
            "vm-r20-1",
            orphan_live_proc,
            prior_state="stopped",
            running_confirmed=True,
            reservation_token=lost_owner_id,
            tart_home=store,
        )
        assert cleaned is False
        assert orphan_live_proc.terminated is False
        assert stop_calls == []

    def test_pending_release_marker_rejects_non_string_handoff_stage_with_fabric_error(
        self, tmp_path: Path
    ) -> None:
        """CR R20 #5: non-string `handoff_stage` (e.g. `[]`, `123`, `{}`) raises FabricError with
        marker path and cleanup hint instead of TypeError; omitted/None legacy markers pass."""
        paths = SimboxPaths(home=tmp_path / "home-r20-5")
        store = (tmp_path / "store-r20-5").resolve()
        store.mkdir()
        driver = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        marker_dir = paths.home / "fabric" / "tart-pending-releases"
        marker_dir.mkdir(mode=0o700, parents=True)

        bad_token = "11223344556677889900aabbccddeeff"
        bad_marker = marker_dir / f"{bad_token}.json"
        for bad_stage in ([], {}, 123, True, "unknown_stage"):
            bad_marker.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "token": bad_token,
                        "handoff_stage": bad_stage,
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(bad_marker, 0o600)
            with pytest.raises(FabricError, match="Corrupt Tart pending-release marker") as exc:
                driver._load_durable_pending_release_markers()
            assert str(bad_marker) in str(exc.value)
            assert exc.value.hint is not None and str(bad_marker) in exc.value.hint
        bad_marker.unlink()

        # Legacy markers omitting `handoff_stage` (or with explicit None) stay accepted!
        legacy_token = "ffeeddccbbaa00998877665544332211"
        legacy_marker = marker_dir / f"{legacy_token}.json"
        for payload in (
            {"schema_version": 1, "token": legacy_token},
            {"schema_version": 1, "token": legacy_token, "handoff_stage": None},
        ):
            legacy_marker.write_text(json.dumps(payload), encoding="utf-8")
            os.chmod(legacy_marker, 0o600)
            assert driver._load_durable_pending_release_markers() == {legacy_token}

    def test_wall_clock_jump_past_expiry_never_retires_marker_while_token_is_on_disk(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R20 #6: a wall-clock jump filtering out a persisted reservation during readback or
        drain MUST NEVER retire `<token>.json` until `tart-sla.json` no longer contains it."""
        paths = SimboxPaths(home=tmp_path / "home-r20-6")
        store = (tmp_path / "store-r20-6").resolve()
        store.mkdir()
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # Controlled wall clock (`time.time`) separate from monotonic boot deadline!
        # CR R21 #5: capture unpatched `real_time_fn` BEFORE monkeypatching `time.time` so the
        # fresh-process control stamps `expires_at` against real wall time (unexpired!).
        real_time_fn = time.time
        base_wall = 1_700_000_000.0
        wall_clock = [base_wall]
        monkeypatch.setattr(mac_tart_vm.time, "time", lambda: wall_clock[0])

        vm_running = False

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r20-6",
                                "State": "running" if vm_running else "stopped",
                                "Running": vm_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.116\n")
            if argv[1] == "stop":
                raise AssertionError("Step B failure must NEVER call tart stop")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        live_proc = _FakePopen(["tart", "run", "vm-r20-6"])

        def _fake_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running
            vm_running = True
            return live_proc

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)

        # Part A: Step A writes `<token>.json`, Step B fails pre-replace with ENOSPC, AND wall
        # clock jumps +10 hours past `expires_at` right before readback!
        real_atomic_write = mac_tart_vm.atomic_write_bytes
        fail_step_b_once = True

        def _fail_step_b_and_jump_clock(
            path: Path, data: bytes, *, mode: int | None = None
        ) -> None:
            nonlocal fail_step_b_once
            if fail_step_b_once and path.name == "tart-sla.json" and b'"reservations": {}' in data:
                fail_step_b_once = False
                wall_clock[0] = base_wall + 36_000.0  # Jump wall clock past `expires_at`!
                raise OSError(errno.ENOSPC, "simulated Step B pre-replace ENOSPC")
            real_atomic_write(path, data, mode=mode)

        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", _fail_step_b_and_jump_clock)
        res = driver.boot_device("vm-r20-6", boot_timeout=10.0)
        assert res.ok is False
        assert res.data["published_live"] is True
        assert res.data["release_outcome"] == "inconclusive"
        assert live_proc.terminated is False

        # Raw `tart-sla.json` STILL contains our token, AND `<token>.json` was NOT unlinked!
        res_key = driver._sla_reservation_key("vm-r20-6")
        raw_res = _read_sla_ledger(paths)["reservations"]
        assert res_key in raw_res
        stuck_token = str(raw_res[res_key]["token"])
        marker_path = paths.home / "fabric" / "tart-pending-releases" / f"{stuck_token}.json"
        assert marker_path.is_file()

        # Part B: Even during `_finish_pending_release_tokens`, if wall clock is STILL past
        # expiry (filtering `stuck_token` out of `active`) AND `_save_sla_ledger` fails, the
        # marker MUST NOT be unlinked while `stuck_token` remains in raw `tart-sla.json`!
        def _fail_ledger_write(path: Path, data: bytes, *, mode: int | None = None) -> None:
            if path.name == "tart-sla.json":
                raise OSError(errno.ENOSPC, "simulated ledger write failure during drain")
            real_atomic_write(path, data, mode=mode)

        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", _fail_ledger_write)
        with driver._sla_lock(timeout=5.0):
            active, known, mut = driver._load_and_reconcile_sla_ledger(now=wall_clock[0])
            assert active == {}  # Filtered out by wall-clock jump!
            with pytest.raises(FabricError):
                driver._finish_pending_release_tokens(active, known_stores=known, mutated=mut)
        assert marker_path.is_file()
        assert res_key in _read_sla_ledger(paths)["reservations"]

        # Once wall clock is corrected (back to real time, before `expires_at`!) and I/O
        # recovers, a genuinely fresh `-I -S` isolated CLI subprocess verifies the reservation is
        # UNEXPIRED & active before draining `<token>.json` and adopting `already_running`!
        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", real_atomic_write)
        real_now = real_time_fn()
        raw_doc = _read_sla_ledger(paths)
        raw_doc["reservations"][res_key]["expires_at"] = real_now + 600.0
        _write_sla_ledger(paths, raw_doc["reservations"])
        with mac_tart_vm._PROCESS_PENDING_RELEASE_LOCK:
            mac_tart_vm._PROCESS_PENDING_RELEASE_TOKENS.clear()

        child_out = _run_isolated_tart_recovery_subprocess(
            tmp_path,
            simbox_home=paths.home,
            tart_home=store,
            vm_name="vm-r20-6",
            running=True,
            bin_dir_name="fake-tart-bin-r20-6",
            assert_active_token=stuck_token,
        )
        assert child_out["ok"] is True
        assert child_out["lt"] == "already_running"
        assert live_proc.terminated is False
        assert _read_sla_ledger(paths)["reservations"] == {}
        assert not marker_path.exists()

    def test_cleanup_lost_or_unverified_ownership_propagates_stop_veto_to_topology(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R21 #1: when cleanup cannot prove reservation ownership, propagate stop veto
        (`published_live=True`) to DriverActionResult, transition ledger, and topology so
        name-based `stop_device()` never kills an adopted or replaced VM."""
        from simbox.fabric.protocol import _forbids_stop_rollback

        tart_home = (tmp_path / "tart-home-r21-1").resolve()
        (tart_home / "vms").mkdir(parents=True)
        _write_fake_tart_vm_config(tart_home, "vm-r21-1")
        paths = SimboxPaths(home=tmp_path / "home-r21-1")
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

        real_time_fn = time.time
        wall_clock = [real_time_fn()]
        monkeypatch.setattr(mac_tart_vm.time, "time", lambda: wall_clock[0])

        # (a) Expired reservation + sibling `already_running` adoption during IP wait + IP failure
        #     -> cleanup declines killing live `proc_a`, sets `published_live=True`, and topology
        #     NEVER invokes `stop_device()`!
        vm_running = False
        seen_cmds: list[list[str]] = []
        driver_a = MacTartVmDriver(paths=paths, tart_home=tart_home, poll_interval=0.005)
        driver_b = MacTartVmDriver(paths=paths, tart_home=tart_home, poll_interval=0.005)
        sibling_adopted = False

        def _fake_run_a(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal sibling_adopted
            seen_cmds.append(list(argv))
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            if argv[1] == "--version":
                return _completed(argv, stdout="2.24.0\n")
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r21-1",
                                "State": "running" if vm_running else "stopped",
                                "Running": vm_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                # Wall clock jumps past Boot A's expiry; Boot B adopts `already_running`!
                wall_clock[0] += 36_000.0
                res_b = driver_b.boot_device("vm-r21-1", boot_timeout=5.0)
                assert res_b.ok is True
                assert res_b.data["lifecycle_transition"] == "already_running"
                sibling_adopted = True
                return _completed(argv, returncode=1, stderr="simulated IP failure after stall")
            if argv[1] == "stop":
                raise AssertionError(
                    "lost-ownership rollback MUST NOT invoke tart stop on adopted VM!"
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_a)
        proc_a = _FakePopen(["tart", "run", "vm-r21-1"])

        def _spawn_a(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running
            vm_running = True
            return proc_a

        monkeypatch.setattr(driver_a, "_spawn_tart_run", _spawn_a)
        stop_device_calls: list[str] = []
        monkeypatch.setattr(
            driver_a,
            "stop_device",
            lambda name, **_kw: stop_device_calls.append(name),
        )

        # Verify direct `boot_device` AND full `apply_topology` veto `stop_device()`!
        res_a = driver_a.boot_device("vm-r21-1", boot_timeout=10.0)
        assert sibling_adopted is True
        assert res_a.ok is False
        assert proc_a.terminated is False
        assert res_a.data["published_live"] is True
        assert res_a.data["boot_transition"]["published_live"] is True
        assert driver_a.last_boot_transition is not None
        assert driver_a.last_boot_transition["published_live"] is True
        assert _forbids_stop_rollback(res_a.data) is True
        assert _forbids_stop_rollback(driver_a.last_boot_transition) is True
        assert reconcile_boot_ownership(
            driver_a,
            boot_res=res_a,
            boot_exc=None,
            created_by_ensure=False,
        ) == (False, False, False, False)
        assert all(cmd[1] != "stop" for cmd in seen_cmds)

        # Full `apply_topology` end-to-end check on the same lost-ownership flow!
        vm_running = False
        sibling_adopted = False
        seen_cmds.clear()
        stop_device_calls.clear()
        proc_a_topo = _FakePopen(["tart", "run", "vm-r21-1"])

        def _spawn_a_topo(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running
            vm_running = True
            return proc_a_topo

        monkeypatch.setattr(driver_a, "_spawn_tart_run", _spawn_a_topo)
        registry = DriverRegistry()
        registry.register(driver_a)
        spec = SimboxProjectSpec(
            project_name="tart-r21-1-proj",
            devices=(
                DeviceSpec(
                    name="vm-r21-1",
                    platform="macos",
                    preset="macos-26-base",
                    backend=BackendKind.MAC_TART_VM,
                ),
            ),
        )
        topo_res = apply_topology(spec, paths=paths, registry=registry, record_provenance=False)
        assert sibling_adopted is True
        assert topo_res.ok is False
        boot_results = [r for r in topo_res.results if r.action == "boot-device"]
        assert len(boot_results) == 1
        assert boot_results[0].ok is False
        assert boot_results[0].data["published_live"] is True
        assert boot_results[0].data["boot_transition"]["published_live"] is True
        assert proc_a_topo.terminated is False
        assert stop_device_calls == []
        assert all(cmd[1] != "stop" for cmd in seen_cmds)

        # (b) Unverified ownership (ledger OSError during cleanup) -> same veto!
        paths_b = SimboxPaths(home=tmp_path / "home-r21-1b")
        driver_eio = MacTartVmDriver(paths=paths_b, tart_home=tart_home, poll_interval=0.005)
        vm_running_b = False
        seen_b: list[list[str]] = []

        def _fake_run_b(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_b.append(list(argv))
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r21-1",
                                "State": "running" if vm_running_b else "stopped",
                                "Running": vm_running_b,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, returncode=1, stderr="simulated IP failure")
            if argv[1] == "stop":
                raise AssertionError("unverified-ownership cleanup MUST NOT call tart stop")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_b)
        proc_b = _FakePopen(["tart", "run", "vm-r21-1"])

        def _spawn_b(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running_b
            vm_running_b = True
            return proc_b

        monkeypatch.setattr(driver_eio, "_spawn_tart_run", _spawn_b)
        real_reconcile_b = driver_eio._load_and_reconcile_sla_ledger
        reconcile_calls_b = 0

        def _fail_reconcile_in_cleanup(
            *, now: float
        ) -> tuple[dict[str, dict[str, Any]], list[str], bool]:
            nonlocal reconcile_calls_b
            reconcile_calls_b += 1
            # Call 1 = admission, Call 2 = post-spawn child_pid, Call 3+ = cleanup & finally EIO!
            if reconcile_calls_b >= 3:
                raise OSError(errno.EIO, "simulated ledger EIO during cleanup ownership check")
            return real_reconcile_b(now=now)

        monkeypatch.setattr(
            driver_eio, "_load_and_reconcile_sla_ledger", _fail_reconcile_in_cleanup
        )
        res_eio = driver_eio.boot_device("vm-r21-1", boot_timeout=10.0)
        assert res_eio.ok is False
        assert proc_b.terminated is False
        assert res_eio.data["published_live"] is True
        assert res_eio.data["boot_transition"]["published_live"] is True
        assert reconcile_boot_ownership(
            driver_eio,
            boot_res=res_eio,
            boot_exc=None,
            created_by_ensure=False,
        ) == (False, False, False, False)
        assert all(cmd[1] != "stop" for cmd in seen_b)

        # (c) Inverse control: still-owned token runs fenced cleanup normally with NO false veto!
        paths_c = SimboxPaths(home=tmp_path / "home-r21-1c")
        driver_owned = MacTartVmDriver(paths=paths_c, tart_home=tart_home, poll_interval=0.005)
        vm_running_c = False
        seen_c: list[list[str]] = []

        def _fake_run_c(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal vm_running_c
            seen_c.append(list(argv))
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r21-1",
                                "State": "running" if vm_running_c else "stopped",
                                "Running": vm_running_c,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, returncode=1, stderr="simulated IP failure")
            if argv[1] == "stop":
                vm_running_c = False
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_c)

        def _stop_owned_c() -> None:
            nonlocal vm_running_c
            vm_running_c = False

        proc_c = _FakePopen(["tart", "run", "vm-r21-1"], on_terminate=_stop_owned_c)

        def _spawn_c(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running_c
            vm_running_c = True
            return proc_c

        monkeypatch.setattr(driver_owned, "_spawn_tart_run", _spawn_c)
        res_owned = driver_owned.boot_device("vm-r21-1", boot_timeout=10.0)
        assert res_owned.ok is False
        assert proc_c.terminated is True
        assert ["/opt/homebrew/bin/tart", "stop", "vm-r21-1"] not in seen_c
        assert res_owned.data["published_live"] is False
        assert res_owned.data["cleanup_succeeded"] is True
        assert _forbids_stop_rollback(res_owned.data) is False
        assert _read_sla_ledger(paths_c)["reservations"] == {}

        # (d) BaseException (`KeyboardInterrupt`) path with lost ownership propagates stop veto!
        paths_d = SimboxPaths(home=tmp_path / "home-r21-1d")
        driver_ki = MacTartVmDriver(paths=paths_d, tart_home=tart_home, poll_interval=0.005)
        driver_ki_sib = MacTartVmDriver(paths=paths_d, tart_home=tart_home, poll_interval=0.005)
        vm_running_d = False
        seen_d: list[list[str]] = []

        def _fake_run_d(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_d.append(list(argv))
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r21-1",
                                "State": "running" if vm_running_d else "stopped",
                                "Running": vm_running_d,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                wall_clock[0] += 36_000.0
                res_sib = driver_ki_sib.boot_device("vm-r21-1", boot_timeout=5.0)
                assert res_sib.ok is True
                assert res_sib.data["lifecycle_transition"] == "already_running"
                raise KeyboardInterrupt("interrupted after sibling adopted vm")
            if argv[1] == "stop":
                raise AssertionError("BaseException lost-ownership cleanup MUST NOT call tart stop")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_d)
        proc_d = _FakePopen(["tart", "run", "vm-r21-1"])

        def _spawn_d(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running_d
            vm_running_d = True
            return proc_d

        monkeypatch.setattr(driver_ki, "_spawn_tart_run", _spawn_d)
        with pytest.raises(KeyboardInterrupt, match="interrupted after sibling adopted vm") as ki:
            driver_ki.boot_device("vm-r21-1", boot_timeout=10.0)
        assert proc_d.terminated is False
        assert all(cmd[1] != "stop" for cmd in seen_d)
        tr_d = getattr(ki.value, "boot_transition", {})
        assert tr_d["published_live"] is True
        assert _forbids_stop_rollback(tr_d) is True
        assert reconcile_boot_ownership(
            driver_ki,
            boot_res=None,
            boot_exc=ki.value,
            created_by_ensure=False,
        ) == (False, False, False, False)

    def test_raw_ledger_lstat_eio_treated_as_inconclusive_preserving_marker(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R21 #2: `os.lstat` raising EIO on `tart-sla.json` during raw readback or ledger load
        MUST raise FabricError (inconclusive) and preserve `<token>.json`, never looking empty."""
        paths = SimboxPaths(home=tmp_path / "home-r21-2")
        store = (tmp_path / "store-r21-2").resolve()
        store.mkdir()
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        vm_running = False

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r21-2",
                                "State": "running" if vm_running else "stopped",
                                "Running": vm_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.122\n")
            if argv[1] == "stop":
                raise AssertionError("EIO readback failure must NEVER invoke tart stop")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        live_proc = _FakePopen(["tart", "run", "vm-r21-2"])

        def _fake_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running
            vm_running = True
            return live_proc

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)

        real_atomic_write = mac_tart_vm.atomic_write_bytes
        real_lstat = os.lstat
        fail_step_b = True
        inject_lstat_eio = False

        def _fail_step_b_and_arm_lstat_eio(
            path: Path, data: bytes, *, mode: int | None = None
        ) -> None:
            nonlocal fail_step_b, inject_lstat_eio
            if fail_step_b and path.name == "tart-sla.json" and b'"reservations": {}' in data:
                fail_step_b = False
                inject_lstat_eio = True
                raise OSError(errno.ENOSPC, "simulated Step B pre-replace ENOSPC")
            real_atomic_write(path, data, mode=mode)

        def _lstat_with_eio(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
            if inject_lstat_eio and Path(path).name == "tart-sla.json":
                raise OSError(errno.EIO, "simulated lstat EIO on tart-sla.json")
            return real_lstat(path, *args, **kwargs)

        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", _fail_step_b_and_arm_lstat_eio)
        monkeypatch.setattr(mac_tart_vm.os, "lstat", _lstat_with_eio)

        res = driver.boot_device("vm-r21-2", boot_timeout=10.0)
        assert res.ok is False
        assert res.data["published_live"] is True
        assert res.data["release_outcome"] == "inconclusive"
        assert live_proc.terminated is False

        # Directly verify BOTH `_read_raw_sla_ledger_tokens` AND `_load_and_reconcile_sla_ledger`
        # raise FabricError (NEVER returning empty set / empty dict) while `os.lstat` raises EIO!
        with driver._sla_lock(timeout=5.0):
            with pytest.raises(FabricError, match="Failed to inspect Tart SLA ledger"):
                driver._read_raw_sla_ledger_tokens()
            with pytest.raises(FabricError, match="Failed to inspect Tart SLA ledger"):
                driver._load_and_reconcile_sla_ledger(now=time.time())

        # Restore lstat & write; verify `<token>.json` was preserved and retry recovers cleanly!
        inject_lstat_eio = False
        monkeypatch.setattr(mac_tart_vm.os, "lstat", real_lstat)
        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", real_atomic_write)
        res_key = driver._sla_reservation_key("vm-r21-2")
        stuck_token = str(_read_sla_ledger(paths)["reservations"][res_key]["token"])
        marker_path = paths.home / "fabric" / "tart-pending-releases" / f"{stuck_token}.json"
        assert marker_path.is_file()

        res_retry = driver.boot_device("vm-r21-2", boot_timeout=10.0)
        assert res_retry.ok is True
        assert res_retry.data["lifecycle_transition"] == "already_running"
        assert live_proc.terminated is False
        assert _read_sla_ledger(paths)["reservations"] == {}
        assert not marker_path.exists()

    @pytest.mark.parametrize("subcase", ["deadline_expired", "child_exited"])
    def test_pre_step_a_rechecks_deadline_and_child_liveness_after_raw_ledger_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, subcase: str
    ) -> None:
        """CR R21 #3: after `_read_raw_sla_ledger_tokens()` runs on an expiry-filtered token,
        recheck BOTH startup deadline AND `proc.poll()` before entering Step A."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        paths = SimboxPaths(home=tmp_path / f"home-r21-3-{subcase}")
        store = (tmp_path / f"store-r21-3-{subcase}").resolve()
        store.mkdir()

        mono_clock = [5000.0]
        wall_clock = [1_700_000_000.0]
        monkeypatch.setattr(mac_tart_vm.time, "monotonic", lambda: mono_clock[0])
        monkeypatch.setattr(mac_tart_vm.time, "time", lambda: wall_clock[0])

        vm_running = False

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal vm_running
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r21-3",
                                "State": "running" if vm_running else "stopped",
                                "Running": vm_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                # Advance wall clock past `expires_at` so `_load_and_reconcile_sla_ledger`
                # filters the token out and triggers `_read_raw_sla_ledger_tokens()`, while
                # keeping monotonic clock BEFORE the 10.0s boot deadline!
                wall_clock[0] += 36_000.0
                mono_clock[0] = 5009.0
                return _completed(argv, stdout="192.168.64.123\n")
            if argv[1] == "stop":
                vm_running = False
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        child_proc = _FakePopen(["tart", "run", "vm-r21-3"])

        def _fake_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running
            vm_running = True
            return child_proc

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)

        real_raw_tokens = driver._read_raw_sla_ledger_tokens
        raw_read_fired = False

        def _slow_or_exit_raw_read() -> set[str]:
            nonlocal raw_read_fired
            tokens = real_raw_tokens()
            if not raw_read_fired:
                raw_read_fired = True
                if subcase == "deadline_expired":
                    mono_clock[0] = 5011.0  # Crosses 5010.0 deadline DURING raw read!
                else:
                    child_proc._returncode = 1  # Child exits DURING raw read!
            return tokens

        step_a_called = False
        real_write_marker = driver._write_pending_release_marker

        def _spy_write_marker(*args: Any, **kwargs: Any) -> Path:
            nonlocal step_a_called
            step_a_called = True
            return real_write_marker(*args, **kwargs)

        monkeypatch.setattr(driver, "_read_raw_sla_ledger_tokens", _slow_or_exit_raw_read)
        monkeypatch.setattr(driver, "_write_pending_release_marker", _spy_write_marker)

        res = driver.boot_device("vm-r21-3", boot_timeout=10.0)
        assert raw_read_fired is True
        assert step_a_called is False
        assert res.ok is False
        marker_dir = paths.home / "fabric" / "tart-pending-releases"
        assert not marker_dir.exists() or list(marker_dir.glob("*.json")) == []
        if subcase == "deadline_expired":
            assert "Timed out before releasing SLA reservation" in res.detail
        else:
            assert "exited with status 1 before releasing SLA reservation" in res.detail

    def test_readback_marker_retirement_requires_strict_ledger_dir_fsync(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R21 #4: retiring a marker based on readback alone (drain, release readback, and
        inspection paths) MUST strictly fsync the ledger directory first; if dir sync fails, the
        marker is retained until a subsequent strict sync succeeds."""
        real_fsync_strict = mac_tart_vm._fsync_dir_strict
        real_atomic_write = mac_tart_vm.atomic_write_bytes

        # (a) Drain path (`_finish_pending_release_tokens`, `genuinely_absent_on_disk`):
        paths_a = SimboxPaths(home=tmp_path / "home-r21-4a")
        store_a = (tmp_path / "store-r21-4a").resolve()
        store_a.mkdir()
        drv_a = MacTartVmDriver(paths=paths_a, tart_home=store_a, poll_interval=0.005)
        tok_a = "aaaa1111bbbb2222cccc3333dddd4444"
        marker_a = drv_a._write_pending_release_marker(
            tok_a,
            vm_name="vm-r21-4a",
            tart_home=str(store_a),
            store_fs_id=mac_tart_vm._stat_store_fs_identity(store_a),
            handoff_stage="step_a_commit",
        )
        _write_sla_ledger(paths_a, {})
        fabric_dir_a = paths_a.home / "fabric"

        def _fail_fabric_sync_a(directory: Path) -> None:
            if directory == fabric_dir_a:
                raise OSError(errno.EIO, "simulated ledger dir fsync EIO in drain")
            real_fsync_strict(directory)

        monkeypatch.setattr(mac_tart_vm, "_fsync_dir_strict", _fail_fabric_sync_a)
        with drv_a._sla_lock(timeout=5.0):
            act, known, mut = drv_a._load_and_reconcile_sla_ledger(now=time.time())
            drv_a._finish_pending_release_tokens(act, known_stores=known, mutated=mut)
        assert marker_a.is_file()  # Retained when ledger-dir sync fails!

        monkeypatch.setattr(mac_tart_vm, "_fsync_dir_strict", real_fsync_strict)
        with drv_a._sla_lock(timeout=5.0):
            act, known, mut = drv_a._load_and_reconcile_sla_ledger(now=time.time())
            drv_a._finish_pending_release_tokens(act, known_stores=known, mutated=mut)
        assert not marker_a.exists()  # Retired once ledger-dir sync succeeds!

        # (b) Release readback path (`_release_sla_reservation`, Step B post-replace dir sync fails
        #     persistently): publication succeeds with warning AND retains `<token>.json` until
        #     strict ledger-dir fsync succeeds!
        paths_b = SimboxPaths(home=tmp_path / "home-r21-4b")
        store_b = (tmp_path / "store-r21-4b").resolve()
        store_b.mkdir()
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        vm_running_b = False

        def _fake_run_b(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r21-4b",
                                "State": "running" if vm_running_b else "stopped",
                                "Running": vm_running_b,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.124\n")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_b)
        drv_b = MacTartVmDriver(paths=paths_b, tart_home=store_b, poll_interval=0.005)
        proc_b = _FakePopen(["tart", "run", "vm-r21-4b"])

        def _spawn_b(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running_b
            vm_running_b = True
            return proc_b

        monkeypatch.setattr(drv_b, "_spawn_tart_run", _spawn_b)
        fail_b_sync = False
        fabric_dir_b = paths_b.home / "fabric"

        def _arm_persistent_sync_eio(path: Path, data: bytes, *, mode: int | None = None) -> None:
            nonlocal fail_b_sync
            real_atomic_write(path, data, mode=mode)
            if path.name == "tart-sla.json" and b'"reservations": {}' in data:
                fail_b_sync = True

        def _persistent_sync_eio(directory: Path) -> None:
            if fail_b_sync and directory == fabric_dir_b:
                raise OSError(errno.EIO, "persistent ledger dir fsync EIO")
            real_fsync_strict(directory)

        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", _arm_persistent_sync_eio)
        monkeypatch.setattr(mac_tart_vm, "_fsync_dir_strict", _persistent_sync_eio)
        res_b = drv_b.boot_device("vm-r21-4b", boot_timeout=10.0)
        assert res_b.ok is True
        assert "release_sync_warning" in res_b.data
        assert proc_b.terminated is False
        marker_dir_b = paths_b.home / "fabric" / "tart-pending-releases"
        markers_b = list(marker_dir_b.glob("*.json"))
        assert len(markers_b) == 1  # Retained on persistent dir-sync failure!

        # Once strict ledger-dir fsync recovers, next drain retires the retained marker!
        fail_b_sync = False
        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", real_atomic_write)
        monkeypatch.setattr(mac_tart_vm, "_fsync_dir_strict", real_fsync_strict)
        with drv_b._sla_lock(timeout=5.0):
            act, known, mut = drv_b._load_and_reconcile_sla_ledger(now=time.time())
            drv_b._finish_pending_release_tokens(act, known_stores=known, mutated=mut)
        assert list(marker_dir_b.glob("*.json")) == []

        # (c) Inspection path (`_inspect_sla_reservation_state`, token absent on readback alone):
        paths_c = SimboxPaths(home=tmp_path / "home-r21-4c")
        store_c = (tmp_path / "store-r21-4c").resolve()
        store_c.mkdir()
        drv_c = MacTartVmDriver(paths=paths_c, tart_home=store_c, poll_interval=0.005)
        tok_c = "1111aaaa2222bbbb3333cccc4444dddd"
        marker_c = drv_c._write_pending_release_marker(
            tok_c,
            vm_name="vm-r21-4c",
            tart_home=str(store_c),
            store_fs_id=mac_tart_vm._stat_store_fs_identity(store_c),
            handoff_stage="step_a_commit",
        )
        _write_sla_ledger(paths_c, {})
        fabric_dir_c = paths_c.home / "fabric"

        def _fail_fabric_sync_c(directory: Path) -> None:
            if directory == fabric_dir_c:
                raise OSError(errno.EIO, "simulated ledger dir fsync EIO in inspect")
            real_fsync_strict(directory)

        monkeypatch.setattr(mac_tart_vm, "_fsync_dir_strict", _fail_fabric_sync_c)
        out_fail = drv_c._inspect_sla_reservation_state(
            "vm-r21-4c",
            expected_token=tok_c,
            tart_home=store_c,
            store_fs_id=mac_tart_vm._stat_store_fs_identity(store_c),
        )
        assert out_fail == "published"
        assert marker_c.is_file()  # Retained when strict ledger-dir fsync fails!

        monkeypatch.setattr(mac_tart_vm, "_fsync_dir_strict", real_fsync_strict)
        out_ok = drv_c._inspect_sla_reservation_state(
            "vm-r21-4c",
            expected_token=tok_c,
            tart_home=store_c,
            store_fs_id=mac_tart_vm._stat_store_fs_identity(store_c),
        )
        assert out_ok == "published"
        assert not marker_c.exists()  # Retired once strict ledger-dir fsync succeeds!

    def test_keyboard_interrupt_before_cleanup_ownership_verification_preserves_stop_veto(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R22 #1: fail-safe stop veto (`published_live=True`) MUST be persisted BEFORE
        `_cleanup_failed_boot` verifies ownership or store identity, and cleared ONLY after both
        are confirmed so an earlier KeyboardInterrupt never lets topology call `stop_device`."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # (a) KeyboardInterrupt inside `_sla_lock` during `_cleanup_failed_boot` (right after
        #     `_update_boot_transition`, BEFORE ownership verification or rollback fence!)
        paths_a = SimboxPaths(home=tmp_path / "home-r22-1a")
        store_a = (tmp_path / "store-r22-1a").resolve()
        store_a.mkdir()
        vm_running_a = False

        def _fake_run_a(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r22-1a",
                                "State": "running" if vm_running_a else "stopped",
                                "Running": vm_running_a,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, returncode=1, stderr="simulated IP failure")
            if argv[1] == "stop":
                raise AssertionError("interrupt before ownership verification must not call stop")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_a)
        drv_a = MacTartVmDriver(paths=paths_a, tart_home=store_a, poll_interval=0.005)
        proc_a = _FakePopen(["tart", "run", "vm-r22-1a"])

        def _spawn_a(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running_a
            vm_running_a = True
            return proc_a

        monkeypatch.setattr(drv_a, "_spawn_tart_run", _spawn_a)
        real_lock_a = drv_a._sla_lock
        lock_calls_a = 0

        @contextlib.contextmanager
        def _interrupt_cleanup_lock(*, timeout: float | None = None) -> Iterator[None]:
            nonlocal lock_calls_a
            lock_calls_a += 1
            # Call 1 = admission, Call 2 = post-spawn child_pid, Call 3 = cleanup ownership lock!
            if lock_calls_a == 3:
                # Transition record MUST ALREADY carry fail-safe `published_live=True`!
                assert drv_a.last_boot_transition is not None
                assert drv_a.last_boot_transition["published_live"] is True
                raise KeyboardInterrupt("interrupted before cleanup ownership check")
            with real_lock_a(timeout=timeout):
                yield

        monkeypatch.setattr(drv_a, "_sla_lock", _interrupt_cleanup_lock)
        with pytest.raises(
            KeyboardInterrupt, match="interrupted before cleanup ownership check"
        ) as ki_a:
            drv_a.boot_device("vm-r22-1a", boot_timeout=10.0)
        assert proc_a.terminated is False
        tr_a = getattr(ki_a.value, "boot_transition", {})
        assert tr_a["published_live"] is True
        assert reconcile_boot_ownership(
            drv_a,
            boot_res=None,
            boot_exc=ki_a.value,
            created_by_ensure=False,
        ) == (False, False, False, False)

        # (b) KeyboardInterrupt inside `_verify_admitted_store_available` AFTER ownership check
        #     but BEFORE store identity confirmation -> veto MUST remain set!
        paths_b = SimboxPaths(home=tmp_path / "home-r22-1b")
        store_b = (tmp_path / "store-r22-1b").resolve()
        store_b.mkdir()
        vm_running_b = False

        def _fake_run_b(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r22-1b",
                                "State": "running" if vm_running_b else "stopped",
                                "Running": vm_running_b,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, returncode=1, stderr="simulated IP failure")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_b)
        drv_b = MacTartVmDriver(paths=paths_b, tart_home=store_b, poll_interval=0.005)
        proc_b = _FakePopen(["tart", "run", "vm-r22-1b"])

        def _spawn_b(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running_b
            vm_running_b = True
            return proc_b

        monkeypatch.setattr(drv_b, "_spawn_tart_run", _spawn_b)
        real_verify_store = drv_b._verify_admitted_store_available

        def _interrupt_store_verify(
            admitted_home: Path, expected_fs_id: tuple[int, int] | None
        ) -> None:
            if (
                drv_b.last_boot_transition is not None
                and drv_b.last_boot_transition.get("cleanup_attempted") is True
            ):
                assert drv_b.last_boot_transition["published_live"] is True
                # CR R31 nitpick #1: verify reservation ownership was ALREADY confirmed
                # (`rolling_back=True` persisted and per-VM rollback fence held) before raising,
                # keeping this subcase distinct from pre-ownership-verification interrupts.
                with drv_b._sla_lock():
                    active_b, _stores_b, _mut_b = drv_b._load_and_reconcile_sla_ledger(
                        now=time.time()
                    )
                    matched_key_b = drv_b._find_sla_reservation_key(
                        active_b,
                        store=admitted_home,
                        vm_name="vm-r22-1b",
                        store_fs_id=expected_fs_id,
                    )
                    assert matched_key_b is not None
                    assert active_b[matched_key_b].get("rolling_back") is True
                    assert (
                        drv_b._try_acquire_vm_rollback_fence(
                            admitted_home, "vm-r22-1b", store_fs_id=expected_fs_id
                        )
                        is None
                    )
                raise KeyboardInterrupt("interrupted during cleanup store verification")
            real_verify_store(admitted_home, expected_fs_id)

        monkeypatch.setattr(drv_b, "_verify_admitted_store_available", _interrupt_store_verify)
        with pytest.raises(
            KeyboardInterrupt, match="interrupted during cleanup store verification"
        ) as ki_b:
            drv_b.boot_device("vm-r22-1b", boot_timeout=10.0)
        assert proc_b.terminated is False
        tr_b = getattr(ki_b.value, "boot_transition", {})
        assert tr_b["published_live"] is True
        assert reconcile_boot_ownership(
            drv_b,
            boot_res=None,
            boot_exc=ki_b.value,
            created_by_ensure=False,
        ) == (False, False, False, False)

        # (c) CR R23 #2 + R26 #2: even AFTER ownership + rollback fence + store identity are
        #     confirmed, `finally:` drops the per-VM rollback fence before returning control to
        #     callers, so a KeyboardInterrupt during owned child termination MUST keep
        #     `published_live=True` (never letting topology/verify call unfenced `stop_device`!)
        #     AND schedule token-verified fenced recovery (`cleanup_retry_needed=True`)!
        paths_c = SimboxPaths(home=tmp_path / "home-r22-1c")
        store_c = (tmp_path / "store-r22-1c").resolve()
        store_c.mkdir()
        vm_running_c = False
        interrupt_term_c = True
        ip_fail_c = True
        stop_cmds_c: list[list[str]] = []

        def _fake_run_c(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r22-1c",
                                "State": "running" if vm_running_c else "stopped",
                                "Running": vm_running_c,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                if ip_fail_c:
                    return _completed(argv, returncode=1, stderr="simulated IP failure")
                return _completed(argv, stdout="192.168.64.140\n")
            if argv[1] == "stop":
                stop_cmds_c.append(list(argv))
                raise AssertionError("boot rollback MUST NEVER invoke name-based 'tart stop'")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_c)
        drv_c = MacTartVmDriver(paths=paths_c, tart_home=store_c, poll_interval=0.005)
        real_term_c = drv_c._terminate_spawned_proc

        def _interrupt_term_once(
            proc: subprocess.Popen[bytes], *, deadline: float | None = None
        ) -> bool:
            if interrupt_term_c:
                raise KeyboardInterrupt("interrupted during confirmed-owned child termination")
            return real_term_c(proc, deadline=deadline)

        monkeypatch.setattr(drv_c, "_terminate_spawned_proc", _interrupt_term_once)

        def _stop_vm_c() -> None:
            nonlocal vm_running_c
            vm_running_c = False

        proc_c1 = _FakePopen(["tart", "run", "vm-r22-1c"], on_terminate=_stop_vm_c)
        proc_c2 = _FakePopen(["tart", "run", "vm-r22-1c"], on_terminate=_stop_vm_c)
        spawn_queue_c = [proc_c1, proc_c2]

        def _spawn_c(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running_c
            vm_running_c = True
            return spawn_queue_c.pop(0)

        monkeypatch.setattr(drv_c, "_spawn_tart_run", _spawn_c)
        with pytest.raises(
            KeyboardInterrupt, match="interrupted during confirmed-owned child termination"
        ) as ki_c:
            drv_c.boot_device("vm-r22-1c", boot_timeout=10.0)
        tr_c = getattr(ki_c.value, "boot_transition", {})
        assert tr_c["published_live"] is True
        assert tr_c["cleanup_succeeded"] is False
        assert reconcile_boot_ownership(
            drv_c,
            boot_res=None,
            boot_exc=ki_c.value,
            created_by_ensure=False,
        ) == (False, False, False, False)
        ledger_c = _read_sla_ledger(paths_c)["reservations"]
        res_key_c = drv_c._sla_reservation_key("vm-r22-1c")
        assert res_key_c in ledger_c
        assert ledger_c[res_key_c]["cleanup_interrupted"] is True
        assert ledger_c[res_key_c]["cleanup_retry_needed"] is True

        # Retry completes fenced cleanup while our exact token is still valid (no marker),
        # terminating ONLY `proc_c1` (NEVER name-based `tart stop`!), retiring the reservation,
        # and starting `proc_c2` cleanly!
        interrupt_term_c = False
        ip_fail_c = False
        res_c2 = drv_c.boot_device("vm-r22-1c", boot_timeout=10.0)
        assert res_c2.ok is True
        assert res_c2.data["lifecycle_transition"] == "started"
        assert res_c2.data["published_live"] is False
        assert proc_c1.terminated is True
        assert stop_cmds_c == []
        assert _read_sla_ledger(paths_c)["reservations"] == {}
        # Positive control: a normal successful boot STILL yields `started_by_us=True`!
        assert reconcile_boot_ownership(
            drv_c,
            boot_res=res_c2,
            boot_exc=None,
            created_by_ensure=False,
        ) == (True, False, False, False)

        # (d) Failed owned cleanup MUST NEVER call name-based `tart stop` (any `tart stop` fails
        #     with AssertionError), and MUST keep `published_live=True`, `cleanup_succeeded=False`,
        #     and `cleanup_retry_needed=True` for BOTH:
        #       (d1) failed child exit (un-reaped child even when inventory shows `Running: false`),
        #       (d2) failed live-inventory confirmation after the child DOES exit (`Running: true`).
        class _UnreapableFakePopen(_FakePopen):
            def kill(self) -> None:
                self.killed = True
                if self._on_terminate is not None:
                    self._on_terminate()

        for suffix, unreapable in (("1d1", True), ("1d2", False)):
            paths_d = SimboxPaths(home=tmp_path / f"home-r22-{suffix}")
            store_d = (tmp_path / f"store-r22-{suffix}").resolve()
            store_d.mkdir()
            vm_name_d = f"vm-r22-{suffix}"

            def _make_fake_run_d(
                target_vm: str,
                running_box: list[bool],
            ) -> Callable[..., subprocess.CompletedProcess[str]]:
                def _fake_run_d(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
                    if argv[1] == "list":
                        return _completed(
                            argv,
                            stdout=_tart_list_payload(
                                [
                                    {
                                        "Source": "local",
                                        "Name": target_vm,
                                        "State": "running" if running_box[0] else "stopped",
                                        "Running": running_box[0],
                                    }
                                ]
                            ),
                        )
                    if argv[1] == "ip":
                        return _completed(argv, returncode=1, stderr="simulated IP failure")
                    raise AssertionError(f"Unexpected cmd: {argv}")

                return _fake_run_d

            running_box_d = [False]
            monkeypatch.setattr(
                mac_tart_vm, "run_bounded", _make_fake_run_d(vm_name_d, running_box_d)
            )
            drv_d = MacTartVmDriver(paths=paths_d, tart_home=store_d, poll_interval=0.005)
            proc_d: _FakePopen = (
                _UnreapableFakePopen(
                    ["tart", "run", vm_name_d],
                    exit_on_terminate=False,
                    on_terminate=lambda box=running_box_d: box.__setitem__(0, False),
                )
                if unreapable
                else _FakePopen(["tart", "run", vm_name_d], exit_on_terminate=True)
            )

            def _make_spawn_d(
                target_proc: _FakePopen,
                running_box: list[bool],
            ) -> Callable[..., _FakePopen]:
                def _spawn_d(argv: list[str], **_kw: Any) -> _FakePopen:
                    running_box[0] = True
                    return target_proc

                return _spawn_d

            monkeypatch.setattr(drv_d, "_spawn_tart_run", _make_spawn_d(proc_d, running_box_d))
            res_d = drv_d.boot_device(vm_name_d, boot_timeout=10.0)
            assert res_d.ok is False
            assert res_d.data["published_live"] is True
            assert res_d.data["cleanup_succeeded"] is False
            assert proc_d.terminated is True
            if unreapable:
                assert proc_d.killed is True
                assert proc_d.poll() is None
            else:
                assert proc_d.killed is False
                assert proc_d.poll() is not None
            assert reconcile_boot_ownership(
                drv_d,
                boot_res=res_d,
                boot_exc=None,
                created_by_ensure=False,
            ) == (False, False, False, False)
            ledger_d = _read_sla_ledger(paths_d)["reservations"]
            res_key_d = drv_d._sla_reservation_key(vm_name_d)
            assert ledger_d[res_key_d]["cleanup_retry_needed"] is True

    def test_transient_cleanup_ownership_read_oserror_recovers_cleanly_once_io_returns(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R22 #2: a failed boot whose cleanup hit a transient ownership-read OSError keeps
        stop veto while unverified, never hands off as `already_running`, and completes fenced
        cleanup (in `finally` or on the next retry) once ledger I/O returns."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # (a) Immediate recovery in `finally`: OSError hits ONLY `_cleanup_failed_boot` (call 3),
        #     then ledger I/O is readable again in `finally` -> returned failure result STILL
        #     carries `published_live=True`, failed child is cleanly stopped under rollback fence,
        #     reservation is cleared, and the next `boot_device()` starts cleanly!
        paths_a = SimboxPaths(home=tmp_path / "home-r22-2a")
        store_a = (tmp_path / "store-r22-2a").resolve()
        store_a.mkdir()
        vm_running_a = False
        ip_fail_a = True
        stop_cmds_a: list[list[str]] = []

        def _fake_run_a(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal vm_running_a
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r22-2a",
                                "State": "running" if vm_running_a else "stopped",
                                "Running": vm_running_a,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                if ip_fail_a:
                    return _completed(argv, returncode=1, stderr="simulated IP failure")
                return _completed(argv, stdout="192.168.64.131\n")
            if argv[1] == "stop":
                stop_cmds_a.append(list(argv))
                vm_running_a = False
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_a)
        drv_a = MacTartVmDriver(paths=paths_a, tart_home=store_a, poll_interval=0.005)

        def _stop_vm_a_imm() -> None:
            nonlocal vm_running_a
            vm_running_a = False

        proc_a1 = _FakePopen(["tart", "run", "vm-r22-2a"], on_terminate=_stop_vm_a_imm)
        proc_a2 = _FakePopen(["tart", "run", "vm-r22-2a"], on_terminate=_stop_vm_a_imm)
        spawn_queue_a = [proc_a1, proc_a2]

        def _spawn_a(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running_a
            vm_running_a = True
            return spawn_queue_a.pop(0)

        monkeypatch.setattr(drv_a, "_spawn_tart_run", _spawn_a)
        real_rec_a = drv_a._load_and_reconcile_sla_ledger
        rec_calls_a = 0

        def _transient_eio_once(*, now: float) -> tuple[dict[str, dict[str, Any]], list[str], bool]:
            nonlocal rec_calls_a
            rec_calls_a += 1
            if rec_calls_a == 3:
                raise OSError(errno.EIO, "transient ledger EIO in cleanup")
            return real_rec_a(now=now)

        monkeypatch.setattr(drv_a, "_load_and_reconcile_sla_ledger", _transient_eio_once)
        res_a1 = drv_a.boot_device("vm-r22-2a", boot_timeout=10.0)
        assert res_a1.ok is False
        assert res_a1.data["published_live"] is True
        assert proc_a1.terminated is True
        assert stop_cmds_a == []
        assert _read_sla_ledger(paths_a)["reservations"] == {}

        ip_fail_a = False
        res_a2 = drv_a.boot_device("vm-r22-2a", boot_timeout=10.0)
        assert res_a2.ok is True
        assert res_a2.data["lifecycle_transition"] == "started"
        assert _read_sla_ledger(paths_a)["reservations"] == {}

        # (b) Deferred recovery on next `boot_device()` retry: OSError spans BOTH cleanup AND
        #     `finally` -> first boot leaves `proc_b1` untouched with `published_live=True`, then
        #     once OSError clears, next `boot_device()` confirms the exact token (no marker),
        #     stops `proc_b1` under rollback fence, removes stale reservation, and boots `proc_b2`!
        paths_b = SimboxPaths(home=tmp_path / "home-r22-2b")
        store_b = (tmp_path / "store-r22-2b").resolve()
        store_b.mkdir()
        vm_running_b = False
        ip_fail_b = True
        stop_cmds_b: list[list[str]] = []

        def _fake_run_b(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal vm_running_b
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r22-2b",
                                "State": "running" if vm_running_b else "stopped",
                                "Running": vm_running_b,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                if ip_fail_b:
                    return _completed(argv, returncode=1, stderr="simulated IP failure")
                return _completed(argv, stdout="192.168.64.132\n")
            if argv[1] == "stop":
                stop_cmds_b.append(list(argv))
                vm_running_b = False
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_b)
        drv_b = MacTartVmDriver(paths=paths_b, tart_home=store_b, poll_interval=0.005)

        def _stop_vm_b() -> None:
            nonlocal vm_running_b
            vm_running_b = False

        proc_b1 = _FakePopen(["tart", "run", "vm-r22-2b"], on_terminate=_stop_vm_b)
        proc_b2 = _FakePopen(["tart", "run", "vm-r22-2b"], on_terminate=_stop_vm_b)
        spawn_queue_b = [proc_b1, proc_b2]

        def _spawn_b(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running_b
            vm_running_b = True
            return spawn_queue_b.pop(0)

        monkeypatch.setattr(drv_b, "_spawn_tart_run", _spawn_b)
        real_rec_b = drv_b._load_and_reconcile_sla_ledger
        rec_calls_b = 0
        fail_eio_b = True

        def _span_eio_cleanup_and_finally(
            *, now: float
        ) -> tuple[dict[str, dict[str, Any]], list[str], bool]:
            nonlocal rec_calls_b
            rec_calls_b += 1
            if fail_eio_b and rec_calls_b >= 3:
                raise OSError(errno.EIO, "ledger EIO spanning cleanup and finally")
            return real_rec_b(now=now)

        monkeypatch.setattr(drv_b, "_load_and_reconcile_sla_ledger", _span_eio_cleanup_and_finally)
        res_b1 = drv_b.boot_device("vm-r22-2b", boot_timeout=10.0)
        assert res_b1.ok is False
        assert res_b1.data["published_live"] is True
        assert proc_b1.terminated is False
        assert stop_cmds_b == []
        res_key_b = drv_b._sla_reservation_key("vm-r22-2b")
        assert res_key_b in _read_sla_ledger(paths_b)["reservations"]

        # Clear EIO: retry via a FRESH driver instance in the same process terminates `proc_b1`
        # under the rollback fence (NEVER calling name-based `tart stop`!) and starts `proc_b2`!
        fail_eio_b = False
        ip_fail_b = False
        drv_b_retry = MacTartVmDriver(paths=paths_b, tart_home=store_b, poll_interval=0.005)
        monkeypatch.setattr(drv_b_retry, "_spawn_tart_run", _spawn_b)
        res_b2 = drv_b_retry.boot_device("vm-r22-2b", boot_timeout=10.0)
        assert res_b2.ok is True
        assert res_b2.data["lifecycle_transition"] == "started"
        assert proc_b1.terminated is True
        assert stop_cmds_b == []
        assert _read_sla_ledger(paths_b)["reservations"] == {}

        # (c) Seeded persisted-record reader coverage: verifies recovery of a pre-existing
        #     `cleanup_retry_needed=True` ledger entry with zero in-process state via verified
        #     child PID termination (NEVER calling name-based `tart stop`; see also
        #     `test_true_cross_process_persisted_cleanup_retry_needed_recovery` for end-to-end
        #     production persistence + fresh isolated subprocess recovery).
        paths_c = SimboxPaths(home=tmp_path / "home-r22-2c")
        store_c = (tmp_path / "store-r22-2c").resolve()
        store_c.mkdir()
        drv_c = MacTartVmDriver(paths=paths_c, tart_home=store_c, poll_interval=0.005)
        store_c_fs = mac_tart_vm._stat_store_fs_identity(store_c)
        key_c = drv_c._sla_reservation_key("vm-r22-2c", tart_home=store_c, store_fs_id=store_c_fs)
        now = time.time()
        seeded_child_pid = 515151
        seeded_fp: dict[str, Any] = {
            "start": "ps-utc:Sun Dec 14 01:00:00 2026",
            "argv": ["/opt/homebrew/bin/tart", "run", "--no-graphics", "vm-r22-2c"],
        }
        _write_sla_ledger(
            paths_c,
            {
                key_c: {
                    "tart_home": str(store_c),
                    "store_dev": store_c_fs[0] if store_c_fs else None,
                    "store_ino": store_c_fs[1] if store_c_fs else None,
                    "vm_name": "vm-r22-2c",
                    "pid": os.getpid(),
                    "child_pid": seeded_child_pid,
                    "child_fingerprint": seeded_fp,
                    "token": "cc11dd22ee33ff44556677889900aabb",
                    "prior_state": "stopped",
                    "cleanup_interrupted": True,
                    "cleanup_retry_needed": True,
                    "acquired_at": now,
                    "expires_at": now + 120.0,
                }
            },
        )
        vm_running_c = True
        seeded_child_alive = True
        seeded_signals: list[tuple[int, int]] = []
        real_kill = os.kill

        def _fake_kill_c(pid: int, sig: int) -> None:
            nonlocal seeded_child_alive, vm_running_c
            if pid == seeded_child_pid:
                seeded_signals.append((pid, sig))
                if sig == 0:
                    if not seeded_child_alive:
                        raise ProcessLookupError(errno.ESRCH, "dead")
                    return
                seeded_child_alive = False
                vm_running_c = False
                return
            real_kill(pid, sig)

        def _fake_probe_c(pid: int, *, timeout: float = 2.0) -> tuple[Any, dict[str, str] | None]:
            _ = timeout
            if pid == seeded_child_pid:
                return ("alive", dict(seeded_fp)) if seeded_child_alive else ("dead", None)
            return ("dead", None)

        def _fake_run_c(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r22-2c",
                                "State": "running" if vm_running_c else "stopped",
                                "Running": vm_running_c,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.133\n")
            if argv[1] == "stop":
                raise AssertionError("deferred recovery MUST NEVER invoke name-based 'tart stop'")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm.os, "kill", _fake_kill_c)
        monkeypatch.setattr(mac_tart_vm, "_probe_os_process_identity", _fake_probe_c)
        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_c)
        proc_c = _FakePopen(["tart", "run", "vm-r22-2c"])

        def _spawn_c(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running_c
            vm_running_c = True
            return proc_c

        monkeypatch.setattr(drv_c, "_spawn_tart_run", _spawn_c)
        res_c = drv_c.boot_device("vm-r22-2c", boot_timeout=10.0)
        assert res_c.ok is True
        assert res_c.data["lifecycle_transition"] == "started"
        assert (seeded_child_pid, signal.SIGTERM) in seeded_signals
        assert _read_sla_ledger(paths_c)["reservations"] == {}

        # (d) Inverse control: if a durable handoff marker exists OR the token is gone (adopted),
        #     deferred cleanup recovery MUST NOT terminate the live child or invoke `tart stop`!
        paths_d = SimboxPaths(home=tmp_path / "home-r22-2d")
        store_d = (tmp_path / "store-r22-2d").resolve()
        store_d.mkdir()
        drv_d = MacTartVmDriver(paths=paths_d, tart_home=store_d, poll_interval=0.005)
        store_d_fs = mac_tart_vm._stat_store_fs_identity(store_d)
        tok_marked = "dd11ee22ff3300445566778899aabbcc"
        tok_gone = "ee11ff220033445566778899aabbccdd"
        proc_marked = _FakePopen(["tart", "run", "vm-r22-2d-marked"])
        proc_gone = _FakePopen(["tart", "run", "vm-r22-2d-gone"])
        drv_d._record_pending_failed_cleanup(
            tok_marked,
            vm_name="vm-r22-2d-marked",
            tart_home=store_d,
            store_fs_id=store_d_fs,
            prior_state="stopped",
            proc=proc_marked,
            tart_bin="/opt/homebrew/bin/tart",
        )
        drv_d._record_pending_failed_cleanup(
            tok_gone,
            vm_name="vm-r22-2d-gone",
            tart_home=store_d,
            store_fs_id=store_d_fs,
            prior_state="stopped",
            proc=proc_gone,
            tart_bin="/opt/homebrew/bin/tart",
        )
        drv_d._write_pending_release_marker(
            tok_marked,
            vm_name="vm-r22-2d-marked",
            tart_home=str(store_d),
            store_fs_id=store_d_fs,
            handoff_stage="step_a_commit",
        )
        key_marked = drv_d._sla_reservation_key(
            "vm-r22-2d-marked", tart_home=store_d, store_fs_id=store_d_fs
        )
        _write_sla_ledger(
            paths_d,
            {
                key_marked: {
                    "tart_home": str(store_d),
                    "store_dev": store_d_fs[0] if store_d_fs else None,
                    "store_ino": store_d_fs[1] if store_d_fs else None,
                    "vm_name": "vm-r22-2d-marked",
                    "pid": os.getpid(),
                    "token": tok_marked,
                    "prior_state": "stopped",
                    "cleanup_retry_needed": True,
                    "acquired_at": now,
                    "expires_at": now + 120.0,
                }
            },
        )
        stop_cmds_d: list[list[str]] = []

        def _fake_run_d(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "stop":
                stop_cmds_d.append(list(argv))
                raise AssertionError("recovery must NEVER stop a marked or adopted VM")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_d)
        with drv_d._sla_lock(timeout=5.0):
            act_d, known_d, mut_d = drv_d._load_and_reconcile_sla_ledger(now=time.time())
            drv_d._recover_pending_failed_cleanups(
                act_d,
                known_stores=known_d,
                mutated=mut_d,
                tart_bin="/opt/homebrew/bin/tart",
            )
        assert proc_marked.terminated is False
        assert proc_gone.terminated is False
        assert stop_cmds_d == []
        assert drv_d._get_pending_failed_cleanups_for_ledger() == {}

    def test_deferred_cleanup_never_stops_live_suspended_vm_and_suspend_reconfirms_state(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R23 #1: deferred recovery with cached `prior_state='stopped'` MUST check live
        VM state and NEVER call `tart stop` on a live-suspended VM, and `suspend_device()` MUST
        re-confirm `suspended` state AFTER `_reconcile_stale_sla_reservations()`."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # (a) Failed cold boot (`prior_state="stopped"`) leaves in-process pending cleanup ->
        #     same process runs `suspend_device()` -> deferred recovery sees live `suspended`,
        #     NEVER calls `tart stop`, reaps failed child, and `suspend_device()` confirms
        #     post-reconcile state is still `suspended` before returning `ok=True`!
        paths_a = SimboxPaths(home=tmp_path / "home-r23-1a")
        store_a = (tmp_path / "store-r23-1a").resolve()
        store_a.mkdir()
        vm_state_a = "stopped"
        vm_running_a = False
        seen_cmds_a: list[list[str]] = []

        def _fake_run_a(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal vm_state_a, vm_running_a
            seen_cmds_a.append(list(argv))
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r23-susp",
                                "State": vm_state_a,
                                "Running": vm_running_a,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, returncode=1, stderr="simulated IP failure")
            if argv[1] == "suspend":
                vm_state_a = "suspended"
                vm_running_a = False
                return _completed(argv, returncode=0)
            if argv[1] == "stop":
                raise AssertionError(
                    "deferred recovery MUST NEVER invoke 'tart stop' on a live-suspended VM!"
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_a)
        drv_a = MacTartVmDriver(paths=paths_a, tart_home=store_a, poll_interval=0.005)
        proc_cold = _FakePopen(["tart", "run", "vm-r23-susp"])

        def _spawn_a(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_state_a, vm_running_a
            vm_state_a = "running"
            vm_running_a = True
            return proc_cold

        monkeypatch.setattr(drv_a, "_spawn_tart_run", _spawn_a)
        real_rec_a = drv_a._load_and_reconcile_sla_ledger
        rec_calls_a = 0
        fail_eio_a = True

        def _eio_on_cleanup_and_finally(
            *, now: float
        ) -> tuple[dict[str, dict[str, Any]], list[str], bool]:
            nonlocal rec_calls_a
            rec_calls_a += 1
            if fail_eio_a and rec_calls_a >= 3:
                raise OSError(errno.EIO, "transient ledger EIO")
            return real_rec_a(now=now)

        monkeypatch.setattr(drv_a, "_load_and_reconcile_sla_ledger", _eio_on_cleanup_and_finally)
        boot_fail = drv_a.boot_device("vm-r23-susp", boot_timeout=10.0)
        assert boot_fail.ok is False
        assert boot_fail.data["published_live"] is True
        assert drv_a._get_pending_failed_cleanups_for_ledger() != {}

        # Clear EIO and suspend in the SAME process: deferred recovery runs inside
        # `suspend_device()`, sees live `suspended`, preserves saved state without `tart stop`,
        # reaps `proc_cold`, retires reservation, and `suspend_device()` re-confirms `suspended`.
        fail_eio_a = False
        seen_cmds_a.clear()
        susp_res = drv_a.suspend_device("vm-r23-susp", timeout=10.0)
        assert susp_res.ok is True
        assert susp_res.data["state"] == "suspended"
        assert susp_res.data["running"] is False
        assert vm_state_a == "suspended"
        assert proc_cold.terminated is True
        assert not any(cmd[1] == "stop" for cmd in seen_cmds_a)
        assert _read_sla_ledger(paths_a)["reservations"] == {}

        # (b) Control: if VM state changes away from `suspended` during reconciliation,
        #     `suspend_device()` MUST return `ok=False` reporting the actual state!
        paths_b = SimboxPaths(home=tmp_path / "home-r23-1b")
        store_b = (tmp_path / "store-r23-1b").resolve()
        store_b.mkdir()
        vm_state_b = "running"
        vm_running_b = True

        def _fake_run_b(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal vm_state_b, vm_running_b
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r23-drift",
                                "State": vm_state_b,
                                "Running": vm_running_b,
                            }
                        ]
                    ),
                )
            if argv[1] == "suspend":
                vm_state_b = "suspended"
                vm_running_b = False
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_b)
        drv_b = MacTartVmDriver(paths=paths_b, tart_home=store_b, poll_interval=0.005)

        def _mutate_state_during_reconcile(
            *, tart_bin: str | None = None, deadline: float | None = None
        ) -> None:
            nonlocal vm_state_b, vm_running_b
            _ = (tart_bin, deadline)
            vm_state_b = "stopped"
            vm_running_b = False

        monkeypatch.setattr(
            drv_b, "_reconcile_stale_sla_reservations", _mutate_state_during_reconcile
        )
        drift_res = drv_b.suspend_device("vm-r23-drift", timeout=10.0)
        assert drift_res.ok is False
        assert drift_res.data["state"] == "stopped"
        assert drift_res.data["running"] is False
        assert "did not remain suspended" in drift_res.detail

    def test_cross_process_suspended_resume_recovery_verifies_child_fingerprint(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R23 #3: cross-process recovery of a failed suspended resume terminates ONLY a
        fingerprint-verified `tart run ... <vm>` child PID (never signaling unverified/reused
        PIDs and never calling `tart stop`), surfacing an actionable operator hint when
        verification is impossible."""
        # Direct argv-matcher checks (strict against shell wrappers / non-run subcommands / spaces).
        assert mac_tart_vm._command_matches_tart_run_vm(
            ["/opt/homebrew/bin/tart", "run", "--no-graphics", "--suspendable", "vm-fp"], "vm-fp"
        )
        assert mac_tart_vm._command_matches_tart_run_vm(
            ["/Volumes/Build Tools/bin/tart", "run", "--no-graphics", "vm-fp"], "vm-fp"
        )
        assert not mac_tart_vm._command_matches_tart_run_vm(
            ["/bin/sh", "-c", "tart run --no-graphics vm-fp"], "vm-fp"
        )
        assert not mac_tart_vm._command_matches_tart_run_vm(
            ["/opt/homebrew/bin/tart", "set", "--note", "run", "vm-fp"], "vm-fp"
        )
        assert not mac_tart_vm._command_matches_tart_run_vm(
            ["/opt/homebrew/bin/tart", "run", "extra-pos", "vm-fp"], "vm-fp"
        )
        assert not mac_tart_vm._command_matches_tart_run_vm(
            ["/opt/homebrew/bin/tart", "run", "--no-graphics", "other-vm"], "vm-fp"
        )

        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        fake_child_pid = 424242
        expected_fp: dict[str, Any] = {
            "start": "ps-utc:Sun Dec 14 01:00:00 2026",
            "argv": [
                "/opt/homebrew/bin/tart",
                "run",
                "--no-graphics",
                "--suspendable",
                "vm-r23-fp",
            ],
        }

        # (a) Matching fingerprint -> sends SIGTERM to verified child_pid, NEVER calls `tart stop`,
        #     confirms `Running: false` (`suspended`), retires reservation, and resumes cleanly!
        paths_a = SimboxPaths(home=tmp_path / "home-r23-3a")
        store_a = (tmp_path / "store-r23-3a").resolve()
        store_a.mkdir()
        drv_a = MacTartVmDriver(paths=paths_a, tart_home=store_a, poll_interval=0.005)
        fs_a = mac_tart_vm._stat_store_fs_identity(store_a)
        key_a = drv_a._sla_reservation_key("vm-r23-fp", tart_home=store_a, store_fs_id=fs_a)
        now = time.time()
        _write_sla_ledger(
            paths_a,
            {
                key_a: {
                    "tart_home": str(store_a),
                    "store_dev": fs_a[0] if fs_a else None,
                    "store_ino": fs_a[1] if fs_a else None,
                    "vm_name": "vm-r23-fp",
                    "pid": os.getpid(),
                    "child_pid": fake_child_pid,
                    "child_fingerprint": expected_fp,
                    "token": "aa23bb23cc23dd23ee23ff2300112233",
                    "prior_state": "suspended",
                    "cleanup_interrupted": True,
                    "cleanup_retry_needed": True,
                    "acquired_at": now,
                    "expires_at": now + 120.0,
                }
            },
        )
        child_alive_a = True
        vm_running_a = True
        signals_sent_a: list[tuple[int, int]] = []
        real_kill = os.kill

        def _fake_kill_a(pid: int, sig: int) -> None:
            nonlocal child_alive_a, vm_running_a
            if pid == fake_child_pid:
                signals_sent_a.append((pid, sig))
                if sig == 0:
                    if not child_alive_a:
                        raise ProcessLookupError(errno.ESRCH, "dead")
                    return
                child_alive_a = False
                vm_running_a = False
                return
            real_kill(pid, sig)

        def _fake_probe_a(pid: int, *, timeout: float = 2.0) -> tuple[Any, dict[str, str] | None]:
            _ = timeout
            if pid == fake_child_pid:
                return ("alive", dict(expected_fp)) if child_alive_a else ("dead", None)
            return ("dead", None)

        def _fake_run_a(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r23-fp",
                                "State": "running" if vm_running_a else "suspended",
                                "Running": vm_running_a,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.151\n")
            if argv[1] == "stop":
                raise AssertionError("suspended resume recovery must NEVER invoke 'tart stop'!")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm.os, "kill", _fake_kill_a)
        monkeypatch.setattr(mac_tart_vm, "_probe_os_process_identity", _fake_probe_a)
        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_a)
        proc_a2 = _FakePopen(["tart", "run", "vm-r23-fp"])

        def _spawn_a(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running_a
            vm_running_a = True
            return proc_a2

        monkeypatch.setattr(drv_a, "_spawn_tart_run", _spawn_a)
        res_a = drv_a.boot_device("vm-r23-fp", boot_timeout=10.0)
        assert res_a.ok is True
        assert res_a.data["lifecycle_transition"] == "woken"
        assert (fake_child_pid, signal.SIGTERM) in signals_sent_a
        assert _read_sla_ledger(paths_a)["reservations"] == {}

        # (b) PID-reuse mismatch (different process at same PID) -> NEVER signals reused PID,
        #     NEVER calls `tart stop`, retires stale reservation when VM is not running!
        paths_b = SimboxPaths(home=tmp_path / "home-r23-3b")
        store_b = (tmp_path / "store-r23-3b").resolve()
        store_b.mkdir()
        drv_b = MacTartVmDriver(paths=paths_b, tart_home=store_b, poll_interval=0.005)
        fs_b = mac_tart_vm._stat_store_fs_identity(store_b)
        key_b = drv_b._sla_reservation_key("vm-r23-fp", tart_home=store_b, store_fs_id=fs_b)
        _write_sla_ledger(
            paths_b,
            {
                key_b: {
                    "tart_home": str(store_b),
                    "store_dev": fs_b[0] if fs_b else None,
                    "store_ino": fs_b[1] if fs_b else None,
                    "vm_name": "vm-r23-fp",
                    "pid": os.getpid(),
                    "child_pid": fake_child_pid,
                    "child_fingerprint": expected_fp,
                    "token": "bb23cc23dd23ee23ff23001122334455",
                    "prior_state": "suspended",
                    "cleanup_interrupted": True,
                    "cleanup_retry_needed": True,
                    "acquired_at": now,
                    "expires_at": now + 120.0,
                }
            },
        )
        vm_running_b = False
        signals_sent_b: list[tuple[int, int]] = []

        def _fake_kill_b(pid: int, sig: int) -> None:
            if pid == fake_child_pid:
                if sig != 0:
                    signals_sent_b.append((pid, sig))
                    raise AssertionError("MUST NEVER signal a reused/mismatched PID!")
                return
            real_kill(pid, sig)

        def _fake_probe_b(pid: int, *, timeout: float = 2.0) -> tuple[Any, dict[str, Any] | None]:
            _ = timeout
            if pid == fake_child_pid:
                return (
                    "alive",
                    {
                        "start": "ps-utc:Sun Dec 14 01:05:00 2026",
                        "argv": ["/usr/bin/python3", "unrelated-worker.py"],
                    },
                )
            return ("dead", None)

        def _fake_run_b(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r23-fp",
                                "State": "running" if vm_running_b else "suspended",
                                "Running": vm_running_b,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.152\n")
            if argv[1] == "stop":
                raise AssertionError("suspended resume recovery must NEVER invoke 'tart stop'!")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm.os, "kill", _fake_kill_b)
        monkeypatch.setattr(mac_tart_vm, "_probe_os_process_identity", _fake_probe_b)
        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_b)
        proc_b2 = _FakePopen(["tart", "run", "vm-r23-fp"])

        def _spawn_b(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running_b
            vm_running_b = True
            return proc_b2

        monkeypatch.setattr(drv_b, "_spawn_tart_run", _spawn_b)
        res_b = drv_b.boot_device("vm-r23-fp", boot_timeout=10.0)
        assert res_b.ok is True
        assert res_b.data["lifecycle_transition"] == "woken"
        assert signals_sent_b == []
        assert _read_sla_ledger(paths_b)["reservations"] == {}

        # (c1) Missing fingerprint (omitted from reservation) -> NEVER signals PID, NEVER calls
        #      `tart stop`, preserves reservation, and raises actionable operator hint!
        paths_c = SimboxPaths(home=tmp_path / "home-r23-3c1")
        store_c = (tmp_path / "store-r23-3c1").resolve()
        store_c.mkdir()
        drv_c = MacTartVmDriver(paths=paths_c, tart_home=store_c, poll_interval=0.005)
        fs_c = mac_tart_vm._stat_store_fs_identity(store_c)
        key_c = drv_c._sla_reservation_key("vm-r23-fp", tart_home=store_c, store_fs_id=fs_c)
        _write_sla_ledger(
            paths_c,
            {
                key_c: {
                    "tart_home": str(store_c),
                    "store_dev": fs_c[0] if fs_c else None,
                    "store_ino": fs_c[1] if fs_c else None,
                    "vm_name": "vm-r23-fp",
                    "pid": os.getpid(),
                    "child_pid": fake_child_pid,
                    "token": "cc23dd23ee23ff230011223344556677",
                    "prior_state": "suspended",
                    "cleanup_interrupted": True,
                    "cleanup_retry_needed": True,
                    "acquired_at": now,
                    "expires_at": now + 120.0,
                }
            },
        )
        signals_sent_c: list[tuple[int, int]] = []

        def _fake_kill_c(pid: int, sig: int) -> None:
            if pid == fake_child_pid:
                if sig != 0:
                    signals_sent_c.append((pid, sig))
                    raise AssertionError("MUST NEVER signal an unverified PID!")
                return
            real_kill(pid, sig)

        def _fake_run_c(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r23-fp",
                                "State": "running",
                                "Running": True,
                            }
                        ]
                    ),
                )
            if argv[1] == "stop":
                raise AssertionError("unverified suspended recovery must NEVER call 'tart stop'!")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm.os, "kill", _fake_kill_c)
        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_c)
        with pytest.raises(FabricError, match="already has an active startup reservation") as exc_c:
            drv_c.boot_device("vm-r23-fp", boot_timeout=10.0)
        assert signals_sent_c == []
        assert key_c in _read_sla_ledger(paths_c)["reservations"]
        assert "avoid 'tart stop'" in (exc_c.value.hint or "")
        assert str(fake_child_pid) in (exc_c.value.hint or "")

        # (c2) CR R24 #7: Probe error with seeded valid `expected_fp` -> fake probe MUST be
        #      actually invoked (`probe_calls >= 1`), no signal sent, no `tart stop`, retry kept!
        paths_c2 = SimboxPaths(home=tmp_path / "home-r23-3c2")
        store_c2 = (tmp_path / "store-r23-3c2").resolve()
        store_c2.mkdir()
        drv_c2 = MacTartVmDriver(paths=paths_c2, tart_home=store_c2, poll_interval=0.005)
        fs_c2 = mac_tart_vm._stat_store_fs_identity(store_c2)
        key_c2 = drv_c2._sla_reservation_key("vm-r23-fp", tart_home=store_c2, store_fs_id=fs_c2)
        _write_sla_ledger(
            paths_c2,
            {
                key_c2: {
                    "tart_home": str(store_c2),
                    "store_dev": fs_c2[0] if fs_c2 else None,
                    "store_ino": fs_c2[1] if fs_c2 else None,
                    "vm_name": "vm-r23-fp",
                    "pid": os.getpid(),
                    "child_pid": fake_child_pid,
                    "child_fingerprint": expected_fp,
                    "token": "dd23ee23ff2300112233445566778899",
                    "prior_state": "suspended",
                    "cleanup_interrupted": True,
                    "cleanup_retry_needed": True,
                    "acquired_at": now,
                    "expires_at": now + 120.0,
                }
            },
        )
        probe_calls_c2: list[int] = []

        def _error_probe_c2(pid: int, *, timeout: float = 2.0) -> tuple[Any, dict[str, str] | None]:
            _ = timeout
            probe_calls_c2.append(pid)
            return ("error", None)

        monkeypatch.setattr(mac_tart_vm, "_probe_os_process_identity", _error_probe_c2)
        with pytest.raises(
            FabricError, match="already has an active startup reservation"
        ) as exc_c2:
            drv_c2.boot_device("vm-r23-fp", boot_timeout=10.0)
        assert fake_child_pid in probe_calls_c2
        assert signals_sent_c == []
        assert key_c2 in _read_sla_ledger(paths_c2)["reservations"]
        assert "avoid 'tart stop'" in (exc_c2.value.hint or "")

    def test_fenced_recovery_cleanup_recomputes_budget_before_every_step(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R23 #4 + R24 #1: `_execute_fenced_recovery_cleanup` recomputes remaining `deadline`
        budget before EVERY step (never calling `tart stop`) so post-reap `tart list` is NEVER
        invoked past `deadline`."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        paths = SimboxPaths(home=tmp_path / "home-r23-4")
        store = (tmp_path / "store-r23-4").resolve()
        store.mkdir()
        drv = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        store_fs = mac_tart_vm._stat_store_fs_identity(store)
        key = drv._sla_reservation_key("vm-r23-budget", tart_home=store, store_fs_id=store_fs)
        now = time.time()
        budget_child_pid = 434343
        budget_fp: dict[str, Any] = {
            "start": "ps-utc:Sun Dec 14 01:00:00 2026",
            "argv": ["/opt/homebrew/bin/tart", "run", "--no-graphics", "vm-r23-budget"],
        }
        _write_sla_ledger(
            paths,
            {
                key: {
                    "tart_home": str(store),
                    "store_dev": store_fs[0] if store_fs else None,
                    "store_ino": store_fs[1] if store_fs else None,
                    "vm_name": "vm-r23-budget",
                    "pid": os.getpid(),
                    "child_pid": budget_child_pid,
                    "child_fingerprint": budget_fp,
                    "token": "44235523662377238823992300112233",
                    "prior_state": "stopped",
                    "cleanup_interrupted": True,
                    "cleanup_retry_needed": True,
                    "acquired_at": now,
                    "expires_at": now + 120.0,
                }
            },
        )
        clock = [100.0]
        vm_running = True
        child_alive = True
        list_calls_with_timeouts: list[float] = []
        signals_sent: list[tuple[int, int]] = []
        real_kill = os.kill

        monkeypatch.setattr(mac_tart_vm.time, "monotonic", lambda: clock[0])

        def _fake_kill(pid: int, sig: int) -> None:
            nonlocal child_alive, vm_running
            if pid == budget_child_pid:
                signals_sent.append((pid, sig))
                if sig == 0:
                    if not child_alive:
                        raise ProcessLookupError(errno.ESRCH, "dead")
                    return
                child_alive = False
                vm_running = False
                return
            real_kill(pid, sig)

        def _fake_probe(pid: int, *, timeout: float = 2.0) -> tuple[Any, dict[str, str] | None]:
            _ = timeout
            if pid == budget_child_pid:
                if child_alive:
                    return ("alive", dict(budget_fp))
                # Post-SIGTERM poll consumes remaining budget past deadline=105.0!
                clock[0] = 106.0
                return ("dead", None)
            return ("dead", None)

        def _fake_run(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            timeout = float(kw["timeout"])
            if argv[1] == "list":
                list_calls_with_timeouts.append(timeout)
                clock[0] += 1.0  # Pre-reap list consumes 1s -> 4s remaining
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r23-budget",
                                "State": "running" if vm_running else "stopped",
                                "Running": vm_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "stop":
                raise AssertionError("deferred recovery MUST NEVER invoke name-based 'tart stop'")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm.os, "kill", _fake_kill)
        monkeypatch.setattr(mac_tart_vm, "_probe_os_process_identity", _fake_probe)
        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        # First attempt with tight deadline=105.0: pre-reap list sees 5.0s, verified child exit
        # consumes past deadline=105.0 -> post-reap `tart list` MUST NOT be invoked past deadline!
        with drv._sla_lock(timeout=5.0):
            act, known, mut = drv._load_and_reconcile_sla_ledger(now=now)
            drv._recover_pending_failed_cleanups(
                act,
                known_stores=known,
                mutated=mut,
                tart_bin="/opt/homebrew/bin/tart",
                deadline=105.0,
            )
        assert list_calls_with_timeouts == [5.0]
        assert (budget_child_pid, signal.SIGTERM) in signals_sent
        assert key in _read_sla_ledger(paths)["reservations"]

        # Second attempt with sufficient budget confirms `running=False` and retires reservation.
        list_calls_with_timeouts.clear()
        with drv._sla_lock(timeout=5.0):
            act2, known2, mut2 = drv._load_and_reconcile_sla_ledger(now=now)
            drv._recover_pending_failed_cleanups(
                act2,
                known_stores=known2,
                mutated=mut2,
                tart_bin="/opt/homebrew/bin/tart",
                deadline=200.0,
            )
        assert len(list_calls_with_timeouts) == 1
        assert _read_sla_ledger(paths)["reservations"] == {}

    def test_marker_lstat_eio_during_cleanup_schedules_fenced_retry_and_recovers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R23 #5 + R24 #1: a transient `EIO` inspecting `<token>.json` during
        `_cleanup_failed_boot` preserves the stop veto AND schedules fenced cleanup retry once
        `lstat` recovers (terminating ONLY owned child, never calling `tart stop`), whereas a
        confirmed present handoff marker NEVER schedules retry or stops the VM."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # (a) Transient `EIO` on `os.lstat(marker_path)` during cleanup + finally -> veto kept,
        #     `cleanup_retry_needed=True` persisted, then once `EIO` clears to `ENOENT`, retry
        #     terminates owned `proc_a1` under rollback fence (zero `tart stop`) and starts cleanly!
        paths_a = SimboxPaths(home=tmp_path / "home-r23-5a")
        store_a = (tmp_path / "store-r23-5a").resolve()
        store_a.mkdir()
        vm_running_a = False
        ip_fail_a = True
        stop_cmds_a: list[list[str]] = []

        def _fake_run_a(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r23-marker",
                                "State": "running" if vm_running_a else "stopped",
                                "Running": vm_running_a,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                if ip_fail_a:
                    return _completed(argv, returncode=1, stderr="simulated IP failure")
                return _completed(argv, stdout="192.168.64.161\n")
            if argv[1] == "stop":
                stop_cmds_a.append(list(argv))
                raise AssertionError("deferred recovery MUST NEVER invoke name-based 'tart stop'")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_a)
        drv_a = MacTartVmDriver(paths=paths_a, tart_home=store_a, poll_interval=0.005)

        def _stop_vm_a() -> None:
            nonlocal vm_running_a
            vm_running_a = False

        proc_a1 = _FakePopen(["tart", "run", "vm-r23-marker"], on_terminate=_stop_vm_a)
        proc_a2 = _FakePopen(["tart", "run", "vm-r23-marker"], on_terminate=_stop_vm_a)
        spawn_queue_a = [proc_a1, proc_a2]

        def _spawn_a(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running_a
            vm_running_a = True
            return spawn_queue_a.pop(0)

        monkeypatch.setattr(drv_a, "_spawn_tart_run", _spawn_a)
        real_lstat = os.lstat
        marker_dir_name = mac_tart_vm._PENDING_RELEASES_DIR_NAME
        fail_marker_lstat = True

        def _eio_on_marker_lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
            p = Path(path)
            if fail_marker_lstat and p.parent.name == marker_dir_name and p.suffix == ".json":
                raise OSError(errno.EIO, "transient EIO inspecting handoff marker")
            return real_lstat(path, *args, **kwargs)

        monkeypatch.setattr(mac_tart_vm.os, "lstat", _eio_on_marker_lstat)
        res_a1 = drv_a.boot_device("vm-r23-marker", boot_timeout=10.0)
        assert res_a1.ok is False
        assert res_a1.data["published_live"] is True
        assert proc_a1.terminated is False
        assert stop_cmds_a == []
        res_key_a = drv_a._sla_reservation_key("vm-r23-marker")
        ledger_a = _read_sla_ledger(paths_a)["reservations"]
        assert ledger_a[res_key_a]["cleanup_retry_needed"] is True

        # Recover marker inspection (`ENOENT` -> confirmed absent) and retry boot:
        fail_marker_lstat = False
        ip_fail_a = False
        res_a2 = drv_a.boot_device("vm-r23-marker", boot_timeout=10.0)
        assert res_a2.ok is True
        assert res_a2.data["lifecycle_transition"] == "started"
        assert proc_a1.terminated is True
        assert stop_cmds_a == []
        assert _read_sla_ledger(paths_a)["reservations"] == {}

        # (b) Inverse control: confirmed present handoff marker -> keeps veto, NEVER retries
        #     and NEVER calls `tart stop` or terminates the live child!
        paths_b = SimboxPaths(home=tmp_path / "home-r23-5b")
        store_b = (tmp_path / "store-r23-5b").resolve()
        store_b.mkdir()
        vm_running_b = False

        def _fake_run_b(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r23-marked",
                                "State": "running" if vm_running_b else "stopped",
                                "Running": vm_running_b,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, returncode=1, stderr="simulated IP failure")
            if argv[1] == "stop":
                raise AssertionError("confirmed present marker must NEVER trigger 'tart stop'!")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_b)
        drv_b = MacTartVmDriver(paths=paths_b, tart_home=store_b, poll_interval=0.005)
        proc_b = _FakePopen(["tart", "run", "vm-r23-marked"])

        def _spawn_b(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running_b
            vm_running_b = True
            # Plant a durable handoff marker for our live token before failure hits cleanup!
            ledger_now = _read_sla_ledger(paths_b)["reservations"]
            entry_now = next(iter(ledger_now.values()))
            drv_b._write_pending_release_marker(
                entry_now["token"],
                vm_name="vm-r23-marked",
                tart_home=str(store_b),
                store_fs_id=mac_tart_vm._stat_store_fs_identity(store_b),
                handoff_stage="step_a_commit",
            )
            return proc_b

        monkeypatch.setattr(drv_b, "_spawn_tart_run", _spawn_b)
        res_b = drv_b.boot_device("vm-r23-marked", boot_timeout=10.0)
        assert res_b.ok is False
        assert res_b.data["published_live"] is True
        assert proc_b.terminated is False
        assert drv_b._get_pending_failed_cleanups_for_ledger() == {}
        res_key_b = drv_b._sla_reservation_key("vm-r23-marked")
        assert (
            _read_sla_ledger(paths_b)["reservations"][res_key_b].get("cleanup_retry_needed")
            is not True
        )

    def test_true_cross_process_persisted_cleanup_retry_needed_recovery(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R23 #6 + R24 #1: end-to-end cross-process recovery where production
        `_finalize_failed_boot_reservation()` persists `cleanup_retry_needed=True` + real child
        OS fingerprint (`linux:<ticks>` + `/opt/homebrew/bin/tart run --no-graphics vm-r23-xproc`),
        all in-process state is cleared, and a genuinely fresh isolated `python -I -S` subprocess
        verifies the real `/proc/<pid>` fingerprint, terminates ONLY that child via SIGTERM
        (NEVER invoking `tart stop`), retires the reservation, and boots cleanly."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        # Restore real OS process inspection for Process 1 so it captures the real child's
        # kernel `/proc/<pid>/stat` + `/proc/<pid>/cmdline` fingerprint.
        monkeypatch.setattr(
            mac_tart_vm, "_probe_os_process_identity", _REAL_PROBE_OS_PROCESS_IDENTITY
        )
        paths = SimboxPaths(home=tmp_path / "home-r23-6")
        store = (tmp_path / "store-r23-6").resolve()
        store.mkdir()
        state_file = tmp_path / "xproc-vm.state"
        cmd_log = tmp_path / "xproc-tart.log"
        state_file.write_text("stopped\n", encoding="utf-8")

        # Create a real script named `run` so `Popen(["/opt/homebrew/bin/tart", "run",
        # "--no-graphics", "vm-r23-xproc"], executable=sys.executable, cwd=child_cwd)` has exact
        # kernel `/proc/<pid>/cmdline`: `/opt/homebrew/bin/tart run --no-graphics vm-r23-xproc`!
        child_cwd = tmp_path / "fake-tart-run-cwd"
        child_cwd.mkdir()
        (child_cwd / "run").write_text(
            "import signal, sys, time\n"
            "from pathlib import Path\n"
            f"state_path = Path({str(state_file)!r})\n"
            "def _on_term(_signum, _frame):\n"
            "    state_path.write_text('stopped\\n', encoding='utf-8')\n"
            "    sys.exit(0)\n"
            "signal.signal(signal.SIGTERM, _on_term)\n"
            "state_path.write_text('running\\n', encoding='utf-8')\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )

        def _fake_run_p1(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                is_running = state_file.read_text(encoding="utf-8").strip() == "running"
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r23-xproc",
                                "State": "running" if is_running else "stopped",
                                "Running": is_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, returncode=1, stderr="simulated IP failure")
            if argv[1] == "stop":
                return _completed(argv, returncode=1, stderr="simulated transient stop failure")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_p1)
        drv1 = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.01)
        real_child: subprocess.Popen[bytes] | None = None

        def _spawn_real_p1(argv: list[str], **_kw: Any) -> subprocess.Popen[bytes]:
            nonlocal real_child
            real_child = subprocess.Popen(
                ["/opt/homebrew/bin/tart", "run", "--no-graphics", "vm-r23-xproc"],
                executable=sys.executable,
                cwd=child_cwd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            # Wait until child installs its SIGTERM handler and writes "running"; fail setup
            # deterministically if the child does not become ready in time.
            wait_dl = time.monotonic() + 5.0
            child_ready = False
            while time.monotonic() < wait_dl:
                if state_file.read_text(encoding="utf-8").strip() == "running":
                    child_ready = True
                    break
                assert real_child.poll() is None, "fake tart run child exited before ready"
                time.sleep(0.01)
            assert child_ready, "timed out waiting for fake tart run child to become ready"
            return real_child

        monkeypatch.setattr(drv1, "_spawn_tart_run", _spawn_real_p1)
        # Process 1 fails IP -> cleanup ownership read hits transient EIO -> `finally:` retry
        # hits EIO too (leaving `real_child` alive!) -> production finalization persists
        # `cleanup_retry_needed=True` + real `child_pid` + real `child_fingerprint`!
        real_rec = drv1._load_and_reconcile_sla_ledger
        rec_calls = 0

        def _eio_on_cleanup_reads(
            *, now: float
        ) -> tuple[dict[str, dict[str, Any]], list[str], bool]:
            nonlocal rec_calls
            rec_calls += 1
            # Call 1 = admission, Call 2 = post-spawn child_pid + fingerprint,
            # Call 3 = immediate cleanup read, Call 4 = finally immediate-retry cleanup read;
            # Call 5 = `_update_sla_reservation_state` persisting `cleanup_retry_needed=True`!
            if rec_calls in (3, 4):
                raise OSError(errno.EIO, "transient ledger EIO in cleanup")
            return real_rec(now=now)

        monkeypatch.setattr(drv1, "_load_and_reconcile_sla_ledger", _eio_on_cleanup_reads)
        try:
            res1 = drv1.boot_device("vm-r23-xproc", boot_timeout=10.0)
            assert res1.ok is False
            assert res1.data["published_live"] is True
            assert real_child is not None
            assert real_child.poll() is None

            res_key = drv1._sla_reservation_key("vm-r23-xproc")
            persisted = _read_sla_ledger(paths)["reservations"]
            assert res_key in persisted
            assert persisted[res_key]["cleanup_interrupted"] is True
            assert persisted[res_key]["cleanup_retry_needed"] is True
            assert persisted[res_key]["prior_state"] == "stopped"
            assert persisted[res_key]["child_pid"] == real_child.pid
            assert isinstance(persisted[res_key].get("child_fingerprint"), dict)
            persisted_token = persisted[res_key]["token"]

            # Clear ALL in-process pending cleanup state so recovery depends purely on disk ledger.
            with mac_tart_vm._PROCESS_PENDING_CLEANUP_LOCK:
                mac_tart_vm._PROCESS_PENDING_FAILED_CLEANUPS.clear()

            # Launch a genuinely fresh isolated `python -I -S` subprocess with a stateful fake
            # `tart` that EXITS 99 if `tart stop` is ever invoked!
            fake_bin = tmp_path / "fake-tart-xproc"
            fake_bin.mkdir()
            fake_tart = fake_bin / "tart"
            running_json = json.dumps(
                [{"Source": "local", "Name": "vm-r23-xproc", "State": "running", "Running": True}]
            )
            stopped_json = json.dumps(
                [{"Source": "local", "Name": "vm-r23-xproc", "State": "stopped", "Running": False}]
            )
            fake_tart.write_text(
                "#!/bin/sh\n"
                f'STATE_FILE="{state_file}"\n'
                f'CMD_LOG="{cmd_log}"\n'
                'printf "%s\\n" "$*" >> "$CMD_LOG"\n'
                'case "$1" in\n'
                "  list)\n"
                '    st=$(cat "$STATE_FILE")\n'
                '    if [ "$st" = "running" ]; then\n'
                f"      printf '%s\\n' '{running_json}'\n"
                "    else\n"
                f"      printf '%s\\n' '{stopped_json}'\n"
                "    fi\n"
                "    exit 0\n"
                "    ;;\n"
                "  stop)\n"
                "    exit 99\n"
                "    ;;\n"
                "  run)\n"
                '    printf "running\\n" > "$STATE_FILE"\n'
                "    sleep 15\n"
                "    exit 0\n"
                "    ;;\n"
                "  ip)\n"
                '    printf "192.168.64.201\\n"\n'
                "    exit 0\n"
                "    ;;\n"
                "esac\n"
                "exit 1\n",
                encoding="utf-8",
            )
            fake_tart.chmod(0o755)
            src_root = str(Path(mac_tart_vm.__file__).resolve().parents[3])
            child_script = (
                "import json, os, signal, sys\n"
                "from pathlib import Path\n"
                "sys.path.insert(0, sys.argv[4])\n"
                "from simbox.paths import SimboxPaths\n"
                "from simbox.fabric.drivers.mac_tart_vm import MacTartVmDriver\n"
                "drv = MacTartVmDriver(\n"
                "    paths=SimboxPaths(home=Path(sys.argv[1])),\n"
                "    tart_home=Path(sys.argv[2]),\n"
                "    poll_interval=0.01,\n"
                ")\n"
                "res = drv.boot_device(sys.argv[3], boot_timeout=10.0)\n"
                "pid = res.data.get('pid')\n"
                "if isinstance(pid, int) and pid > 0:\n"
                "    try:\n"
                "        os.kill(pid, signal.SIGTERM)\n"
                "    except OSError:\n"
                "        pass\n"
                "print(json.dumps({'ok': res.ok, 'lt': res.data.get('lifecycle_transition'), "
                "'ip': res.data.get('ip'), 'detail': res.detail}))\n"
            )
            sub = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-c",
                    child_script,
                    str(paths.home),
                    str(store),
                    "vm-r23-xproc",
                    src_root,
                ],
                env={"PATH": f"{fake_bin}:/usr/bin:/bin", "HOME": str(tmp_path)},
                capture_output=True,
                text=True,
                timeout=15.0,
                check=False,
            )
            assert sub.returncode == 0, sub.stderr
            out = json.loads(sub.stdout.strip())
            assert out["ok"] is True, out
            assert out["lt"] == "started"
            assert out["ip"] == "192.168.64.201"
            assert real_child.wait(timeout=5.0) == 0
            logged_cmds = cmd_log.read_text(encoding="utf-8").splitlines()
            assert not any(line.startswith("stop ") for line in logged_cmds), logged_cmds
            assert any(line.startswith("run ") for line in logged_cmds)
            assert _read_sla_ledger(paths)["reservations"] == {}
            assert persisted_token not in json.dumps(_read_sla_ledger(paths))
        finally:
            if real_child is not None and real_child.poll() is None:
                real_child.kill()
                real_child.wait(timeout=5.0)

    def test_deferred_rollback_preserves_concurrent_suspend_never_calls_tart_stop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R24 #1: even if a concurrent `suspend_device()` completes right after deferred
        recovery's pre-check `tart list` observes `Running: true`, deferred rollback terminates
        ONLY the owned child and NEVER calls `tart stop`, preserving the saved suspended session;
        and cross-process `child_pid=None` with `running=True` fails closed without `tart stop`."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        paths = SimboxPaths(home=tmp_path / "home-r24-1")
        store = (tmp_path / "store-r24-1").resolve()
        store.mkdir()
        drv = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        store_fs = mac_tart_vm._stat_store_fs_identity(store)
        key = drv._sla_reservation_key("vm-r24-conc", tart_home=store, store_fs_id=store_fs)
        now = time.time()
        tok = "11242224332444245524662477248824"
        _write_sla_ledger(
            paths,
            {
                key: {
                    "tart_home": str(store),
                    "store_dev": store_fs[0] if store_fs else None,
                    "store_ino": store_fs[1] if store_fs else None,
                    "vm_name": "vm-r24-conc",
                    "pid": os.getpid(),
                    "token": tok,
                    "prior_state": "stopped",
                    "cleanup_interrupted": True,
                    "cleanup_retry_needed": True,
                    "acquired_at": now,
                    "expires_at": now + 120.0,
                }
            },
        )
        # First `tart list` sees `Running: true`, THEN a concurrent suspend saves the session
        # before the owned child terminates (simulating the exact TOCTOU window where calling
        # `tart stop` would destroy the newly saved suspended session!).
        list_step = 0
        vm_state = "running"
        vm_running = True

        def _on_child_term() -> None:
            nonlocal vm_state, vm_running
            vm_state = "suspended"
            vm_running = False

        proc_owned = _FakePopen(["tart", "run", "vm-r24-conc"], on_terminate=_on_child_term)
        drv._record_pending_failed_cleanup(
            tok,
            vm_name="vm-r24-conc",
            tart_home=store,
            store_fs_id=store_fs,
            prior_state="stopped",
            proc=proc_owned,
            tart_bin="/opt/homebrew/bin/tart",
        )

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_step, vm_state, vm_running
            if argv[1] == "list":
                list_step += 1
                if list_step == 1:
                    # Report running right before concurrent suspend finishes!
                    payload = _tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r24-conc",
                                "State": "running",
                                "Running": True,
                            }
                        ]
                    )
                    vm_state = "suspended"
                    vm_running = False
                    return _completed(argv, stdout=payload)
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r24-conc",
                                "State": vm_state,
                                "Running": vm_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "stop":
                raise AssertionError(
                    "deferred rollback MUST NEVER invoke 'tart stop' (destroys concurrent suspend!)"
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        with drv._sla_lock(timeout=5.0):
            act, known, mut = drv._load_and_reconcile_sla_ledger(now=now)
            drv._recover_pending_failed_cleanups(
                act, known_stores=known, mutated=mut, tart_bin="/opt/homebrew/bin/tart"
            )
        assert proc_owned.terminated is True
        assert vm_state == "suspended"
        assert _read_sla_ledger(paths)["reservations"] == {}

        # Cross-process `child_pid=None` while `Running: true` -> MUST fail closed (retain
        # retry record) WITHOUT calling `tart stop`!
        _write_sla_ledger(
            paths,
            {
                key: {
                    "tart_home": str(store),
                    "store_dev": store_fs[0] if store_fs else None,
                    "store_ino": store_fs[1] if store_fs else None,
                    "vm_name": "vm-r24-conc",
                    "pid": os.getpid(),
                    "token": "22243324442455246624772488249924",
                    "prior_state": "stopped",
                    "cleanup_interrupted": True,
                    "cleanup_retry_needed": True,
                    "acquired_at": now,
                    "expires_at": now + 120.0,
                }
            },
        )
        monkeypatch.setattr(
            mac_tart_vm,
            "run_bounded",
            lambda argv, **_kw: (
                _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r24-conc",
                                "State": "running",
                                "Running": True,
                            }
                        ]
                    ),
                )
                if argv[1] == "list"
                else (_ for _ in ()).throw(AssertionError(f"Unexpected cmd: {argv}"))
            ),
        )
        with drv._sla_lock(timeout=5.0):
            act2, known2, mut2 = drv._load_and_reconcile_sla_ledger(now=now)
            drv._recover_pending_failed_cleanups(
                act2, known_stores=known2, mutated=mut2, tart_bin="/opt/homebrew/bin/tart"
            )
        assert key in _read_sla_ledger(paths)["reservations"]

    def test_cleanup_retry_needed_survives_startup_expiry_while_ordinary_reservation_expires(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R24 #2: `cleanup_retry_needed=True` recovery records MUST survive past startup
        `expires_at` (never allowing `already_running` handoff before fenced recovery confirms
        the failed boot stopped), while ordinary startup reservations still expire normally."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        real_kill = os.kill
        past = time.time() - 600.0

        # (a) Failed cold boot + failed suspended resume both past `expires_at`: next
        #     `boot_device()` runs fenced recovery on verified child (never `already_running`,
        #     never `tart stop`), retires reservation, and starts/resumes cleanly!
        for prior_state, expected_lt in (("stopped", "started"), ("suspended", "woken")):
            paths = SimboxPaths(home=tmp_path / f"home-r24-2-{prior_state}")
            store = (tmp_path / f"store-r24-2-{prior_state}").resolve()
            store.mkdir()
            drv = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
            fs_id = mac_tart_vm._stat_store_fs_identity(store)
            vm_name = f"vm-r24-exp-{prior_state}"
            key = drv._sla_reservation_key(vm_name, tart_home=store, store_fs_id=fs_id)
            child_pid = 616161
            child_fp: dict[str, Any] = {
                "start": "ps-utc:Sun Dec 14 01:00:00 2026",
                "argv": ["/opt/homebrew/bin/tart", "run", "--no-graphics", vm_name],
            }
            _write_sla_ledger(
                paths,
                {
                    key: {
                        "tart_home": str(store),
                        "store_dev": fs_id[0] if fs_id else None,
                        "store_ino": fs_id[1] if fs_id else None,
                        "vm_name": vm_name,
                        "pid": os.getpid(),
                        "child_pid": child_pid,
                        "child_fingerprint": child_fp,
                        "token": f"aa24bb24cc24dd24ee24ff24{len(prior_state):08x}",
                        "prior_state": prior_state,
                        "cleanup_interrupted": True,
                        "cleanup_retry_needed": True,
                        "acquired_at": past - 120.0,
                        "expires_at": past,  # ALREADY EXPIRED!
                    }
                },
            )
            loop_state = {"child_alive": True, "vm_running": True}
            signals_sent: list[tuple[int, int]] = []

            def _fake_kill(
                pid: int,
                sig: int,
                *,
                _cpid: int = child_pid,
                _sigs: list[tuple[int, int]] = signals_sent,
                _st: dict[str, bool] = loop_state,
            ) -> None:
                if pid == _cpid:
                    _sigs.append((pid, sig))
                    if sig == 0:
                        if not _st["child_alive"]:
                            raise ProcessLookupError(errno.ESRCH, "dead")
                        return
                    _st["child_alive"] = False
                    _st["vm_running"] = False
                    return
                real_kill(pid, sig)

            def _fake_probe(
                pid: int,
                *,
                timeout: float = 2.0,
                _cpid: int = child_pid,
                _fp: dict[str, Any] = child_fp,
                _st: dict[str, bool] = loop_state,
            ) -> tuple[Any, dict[str, Any] | None]:
                _ = timeout
                if pid == _cpid:
                    return ("alive", dict(_fp)) if _st["child_alive"] else ("dead", None)
                return ("dead", None)

            def _fake_run(
                argv: list[str],
                *,
                _vm: str = vm_name,
                _ps: str = prior_state,
                _st: dict[str, bool] = loop_state,
                **_kw: Any,
            ) -> subprocess.CompletedProcess[str]:
                if argv[1] == "list":
                    return _completed(
                        argv,
                        stdout=_tart_list_payload(
                            [
                                {
                                    "Source": "local",
                                    "Name": _vm,
                                    "State": "running" if _st["vm_running"] else _ps,
                                    "Running": _st["vm_running"],
                                }
                            ]
                        ),
                    )
                if argv[1] == "ip":
                    return _completed(argv, stdout="192.168.64.170\n")
                if argv[1] == "stop":
                    raise AssertionError("deferred recovery must NEVER call 'tart stop'!")
                raise AssertionError(f"Unexpected cmd: {argv}")

            monkeypatch.setattr(mac_tart_vm.os, "kill", _fake_kill)
            monkeypatch.setattr(mac_tart_vm, "_probe_os_process_identity", _fake_probe)
            monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
            proc_new = _FakePopen(["tart", "run", vm_name])

            def _spawn_new(
                argv: list[str],
                *,
                _p: _FakePopen = proc_new,
                _st: dict[str, bool] = loop_state,
                **_kw: Any,
            ) -> _FakePopen:
                _st["vm_running"] = True
                return _p

            monkeypatch.setattr(drv, "_spawn_tart_run", _spawn_new)
            res = drv.boot_device(vm_name, boot_timeout=10.0)
            assert res.ok is True
            assert res.data["lifecycle_transition"] == expected_lt
            assert (child_pid, signal.SIGTERM) in signals_sent
            assert _read_sla_ledger(paths)["reservations"] == {}

        # (b) Past `expires_at` when child CANNOT be verified -> STILL blocks with FabricError
        #     instead of dropping reservation and returning `already_running`!
        paths_blk = SimboxPaths(home=tmp_path / "home-r24-2-blk")
        store_blk = (tmp_path / "store-r24-2-blk").resolve()
        store_blk.mkdir()
        drv_blk = MacTartVmDriver(paths=paths_blk, tart_home=store_blk, poll_interval=0.005)
        fs_blk = mac_tart_vm._stat_store_fs_identity(store_blk)
        key_blk = drv_blk._sla_reservation_key(
            "vm-r24-exp-blk", tart_home=store_blk, store_fs_id=fs_blk
        )
        _write_sla_ledger(
            paths_blk,
            {
                key_blk: {
                    "tart_home": str(store_blk),
                    "store_dev": fs_blk[0] if fs_blk else None,
                    "store_ino": fs_blk[1] if fs_blk else None,
                    "vm_name": "vm-r24-exp-blk",
                    "pid": os.getpid(),
                    "child_pid": 626262,
                    "token": "bb24cc24dd24ee24ff24001122334455",
                    "prior_state": "stopped",
                    "cleanup_interrupted": True,
                    "cleanup_retry_needed": True,
                    "acquired_at": past - 120.0,
                    "expires_at": past,
                }
            },
        )

        def _fake_kill_blk(pid: int, sig: int) -> None:
            if pid == 626262:
                if sig == 0:
                    return
                pytest.fail(f"Unexpected nonzero signal {sig} to fixture PID {pid}")
            real_kill(pid, sig)

        def _fake_run_blk(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r24-exp-blk",
                                "State": "running",
                                "Running": True,
                            }
                        ]
                    ),
                )
            pytest.fail(f"Unexpected tart command: {argv}")

        monkeypatch.setattr(mac_tart_vm.os, "kill", _fake_kill_blk)
        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_blk)
        with pytest.raises(FabricError, match="already has an active startup reservation"):
            drv_blk.boot_device("vm-r24-exp-blk", boot_timeout=10.0)
        assert key_blk in _read_sla_ledger(paths_blk)["reservations"]

        # (c) Inverse control: ordinary startup reservation WITHOUT `cleanup_retry_needed`
        #     STILL expires normally once `now >= expires_at`!
        paths_ord = SimboxPaths(home=tmp_path / "home-r24-2-ord")
        store_ord = (tmp_path / "store-r24-2-ord").resolve()
        store_ord.mkdir()
        drv_ord = MacTartVmDriver(paths=paths_ord, tart_home=store_ord, poll_interval=0.005)
        fs_ord = mac_tart_vm._stat_store_fs_identity(store_ord)
        key_ord = drv_ord._sla_reservation_key(
            "vm-r24-ord", tart_home=store_ord, store_fs_id=fs_ord
        )
        _write_sla_ledger(
            paths_ord,
            {
                key_ord: {
                    "tart_home": str(store_ord),
                    "store_dev": fs_ord[0] if fs_ord else None,
                    "store_ino": fs_ord[1] if fs_ord else None,
                    "vm_name": "vm-r24-ord",
                    "pid": os.getpid(),
                    "token": "cc24dd24ee24ff240011223344556677",
                    "acquired_at": past - 120.0,
                    "expires_at": past,
                }
            },
        )
        with drv_ord._sla_lock(timeout=5.0):
            active_ord, _, mut_ord = drv_ord._load_and_reconcile_sla_ledger(now=time.time())
        assert active_ord == {}
        assert mut_ord is True

    def test_process_probe_and_child_termination_respect_tight_deadline(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R24 #3: `_probe_os_process_identity` passes tight timeouts (e.g. 0.05s) without
        rounding up to 0.1s (failing immediately on `timeout <= 0`), and verified/spawned child
        termination re-checks `deadline` immediately before SIGTERM and SIGKILL."""
        # (a) Darwin `ps` receives exact `timeout=0.05` (NOT 0.1!), and `<= 0` skips `ps`!
        seen_timeouts: list[float] = []
        monkeypatch.setattr(mac_tart_vm.sys, "platform", "darwin")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/bin/ps" if name == "ps" else None,
        )

        def _fake_ps_run(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            seen_timeouts.append(float(kw["timeout"]))
            return _completed(argv, stdout="S+ Sun Dec 14 01:00:00 2026\n")

        monkeypatch.setattr(mac_tart_vm.subprocess, "run", _fake_ps_run)
        monkeypatch.setattr(
            mac_tart_vm,
            "_read_darwin_procargs2",
            lambda _pid: ("alive", ["/opt/homebrew/bin/tart", "run", "--no-graphics", "vm-t"]),
        )
        st_zero, fp_zero = _REAL_PROBE_OS_PROCESS_IDENTITY(12345, timeout=0.0)
        assert (st_zero, fp_zero) == ("error", None)
        assert seen_timeouts == []
        st_tight, fp_tight = _REAL_PROBE_OS_PROCESS_IDENTITY(12345, timeout=0.05)
        assert st_tight == "alive" and fp_tight is not None
        assert seen_timeouts == [0.05]

        # (b) Pre-SIGTERM deadline expiry during verification probe -> `os.kill` MUST NOT be called!
        paths = SimboxPaths(home=tmp_path / "home-r24-3")
        drv = MacTartVmDriver(paths=paths, poll_interval=0.005)
        fp: dict[str, Any] = {
            "start": "ps-utc:Sun Dec 14 01:00:00 2026",
            "argv": ["/opt/homebrew/bin/tart", "run", "--no-graphics", "vm-t"],
        }
        clock = [100.0]
        monkeypatch.setattr(mac_tart_vm.time, "monotonic", lambda: clock[0])
        signals_b: list[tuple[int, int]] = []
        real_kill = os.kill

        def _forbid_kill(pid: int, sig: int) -> None:
            if pid == 717171:
                signals_b.append((pid, sig))
                raise AssertionError("os.kill MUST NOT be called after deadline expired!")
            real_kill(pid, sig)

        def _probe_exhausts_before_sigterm(
            pid: int, *, timeout: float = 2.0
        ) -> tuple[Any, dict[str, str] | None]:
            _ = (pid, timeout)
            clock[0] = 102.0  # Past deadline=101.0!
            return ("alive", dict(fp))

        monkeypatch.setattr(mac_tart_vm.os, "kill", _forbid_kill)
        monkeypatch.setattr(
            mac_tart_vm, "_probe_os_process_identity", _probe_exhausts_before_sigterm
        )
        assert (
            drv._terminate_verified_child_pid(
                child_pid=717171,
                child_fingerprint=fp,
                vm_name="vm-t",
                deadline=101.0,
                max_step_timeout=5.0,
            )
            is False
        )
        assert signals_b == []

        # (c) Pre-SIGKILL deadline expiry during re-verification -> SIGTERM sent, SIGKILL NOT sent!
        clock[0] = 200.0
        signals_c: list[tuple[int, int]] = []
        probe_count_c = 0

        def _record_kill_c(pid: int, sig: int) -> None:
            if pid == 727272:
                signals_c.append((pid, sig))
                if sig == signal.SIGKILL:
                    raise AssertionError("SIGKILL MUST NOT be sent after deadline expired!")
                return
            real_kill(pid, sig)

        def _probe_exhausts_before_sigkill(
            pid: int, *, timeout: float = 2.0
        ) -> tuple[Any, dict[str, str] | None]:
            nonlocal probe_count_c
            _ = (pid, timeout)
            probe_count_c += 1
            if probe_count_c == 1:
                return ("alive", dict(fp))  # Pre-SIGTERM match within deadline=205.0
            if probe_count_c == 2:
                clock[0] = 203.0  # Advance past term_deadline (202.0) while still < deadline=205.0
                return ("alive", dict(fp))
            # Pre-SIGKILL re-verification probe exhausts past deadline=205.0!
            clock[0] = 206.0
            return ("alive", dict(fp))

        monkeypatch.setattr(mac_tart_vm.os, "kill", _record_kill_c)
        monkeypatch.setattr(
            mac_tart_vm, "_probe_os_process_identity", _probe_exhausts_before_sigkill
        )
        assert (
            drv._terminate_verified_child_pid(
                child_pid=727272,
                child_fingerprint=fp,
                vm_name="vm-t",
                deadline=205.0,
                max_step_timeout=5.0,
            )
            is False
        )
        assert signals_c == [(727272, signal.SIGTERM)]

        # (d) `_terminate_spawned_proc` skips terminate/kill when `deadline` already elapsed!
        proc_exp = _FakePopen(["tart", "run", "vm-t"])
        clock[0] = 300.0
        assert drv._terminate_spawned_proc(proc_exp, deadline=299.0) is False
        assert proc_exp.terminated is False
        assert proc_exp.killed is False

        # (e) Positive control: normal verified termination succeeds when within deadline!
        clock[0] = 400.0
        alive_e = True
        signals_e: list[tuple[int, int]] = []

        def _kill_e(pid: int, sig: int) -> None:
            nonlocal alive_e
            if pid == 737373:
                signals_e.append((pid, sig))
                alive_e = False
                return
            real_kill(pid, sig)

        monkeypatch.setattr(mac_tart_vm.os, "kill", _kill_e)
        monkeypatch.setattr(
            mac_tart_vm,
            "_probe_os_process_identity",
            lambda _pid, *, timeout=2.0: ("alive", dict(fp)) if alive_e else ("dead", None),
        )
        assert (
            drv._terminate_verified_child_pid(
                child_pid=737373,
                child_fingerprint=fp,
                vm_name="vm-t",
                deadline=410.0,
                max_step_timeout=5.0,
            )
            is True
        )
        assert signals_e == [(737373, signal.SIGTERM)]

    def test_darwin_ps_process_identity_uses_utc_and_rejects_legacy_local_ps_prefix(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R24 #4: Darwin `ps` MUST run with `TZ=UTC0` + `LC_ALL=C` producing `ps-utc:...`
        independent of caller's `TZ`, and legacy local-time `ps:...` fingerprints MUST classify
        as `inconclusive` on live PIDs without signaling."""
        monkeypatch.setattr(mac_tart_vm.sys, "platform", "darwin")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/bin/ps" if name == "ps" else None,
        )
        captured_envs: list[dict[str, str]] = []

        def _fake_ps(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            env = dict(kw["env"])
            captured_envs.append(env)
            assert env["TZ"] == "UTC0"
            assert env["LC_ALL"] == "C"
            assert "stat=,lstart=" in argv
            return _completed(argv, stdout="S+ Sun Dec 14 01:00:00 2026\n")

        monkeypatch.setattr(mac_tart_vm.subprocess, "run", _fake_ps)
        monkeypatch.setattr(
            mac_tart_vm,
            "_read_darwin_procargs2",
            lambda _pid: ("alive", ["/opt/homebrew/bin/tart", "run", "--no-graphics", "vm-tz"]),
        )
        monkeypatch.setenv("TZ", "America/Los_Angeles")
        st1, fp1 = _REAL_PROBE_OS_PROCESS_IDENTITY(88888, timeout=1.0)
        monkeypatch.setenv("TZ", "Asia/Tokyo")
        st2, fp2 = _REAL_PROBE_OS_PROCESS_IDENTITY(88888, timeout=1.0)
        assert st1 == "alive" and st2 == "alive"
        assert fp1 == fp2
        assert fp1 is not None and fp1["start"] == "ps-utc:Sun Dec 14 01:00:00 2026"
        assert fp1["argv"] == ["/opt/homebrew/bin/tart", "run", "--no-graphics", "vm-tz"]
        assert len(captured_envs) == 2

        # Darwin zombie (even with empty args) classifies cleanly as "dead".
        monkeypatch.setattr(
            mac_tart_vm.subprocess,
            "run",
            lambda argv, **_kw: _completed(argv, stdout="Z Sun Dec 14 01:00:00 2026\n"),
        )
        assert _REAL_PROBE_OS_PROCESS_IDENTITY(88888, timeout=1.0) == ("dead", None)

        # Legacy local-time `ps:...` fingerprint MUST return "inconclusive" on live PID (never
        # falsely matching or mismatching across TZ changes) and "dead" on dead PID!
        legacy_fp = {
            "start": "ps:Sun Dec 14 01:00:00 2026",
            "command": "/opt/homebrew/bin/tart run --no-graphics vm-tz",
        }
        real_kill = os.kill
        monkeypatch.setattr(
            mac_tart_vm.os,
            "kill",
            lambda pid, sig: None if (pid == 88888 and sig == 0) else real_kill(pid, sig),
        )
        assert (
            mac_tart_vm._verify_process_fingerprint(88888, legacy_fp, vm_name="vm-tz")
            == "inconclusive"
        )
        monkeypatch.setattr(
            mac_tart_vm.os,
            "kill",
            lambda pid, sig: (
                (_ for _ in ()).throw(ProcessLookupError(errno.ESRCH, "dead"))
                if pid == 88888
                else real_kill(pid, sig)
            ),
        )
        assert mac_tart_vm._verify_process_fingerprint(88888, legacy_fp, vm_name="vm-tz") == "dead"

    def test_spawn_time_fingerprint_capture_retries_transient_error_and_finalization_fallback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R24 #5: spawn-time fingerprint capture retries transient probe errors within a
        bounded budget while original `proc` handle is alive, and finalization performs one
        bounded fallback capture while `proc` is still alive (never after exit)."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        valid_fp: dict[str, Any] = {
            "start": "ps-utc:Sun Dec 14 02:00:00 2026",
            "argv": ["/opt/homebrew/bin/tart", "run", "--no-graphics", "vm-r24-cap"],
        }

        # (a) First probe errors transiently, second succeeds while `proc` is alive -> captured!
        paths_a = SimboxPaths(home=tmp_path / "home-r24-5a")
        store_a = (tmp_path / "store-r24-5a").resolve()
        store_a.mkdir()
        drv_a = MacTartVmDriver(paths=paths_a, tart_home=store_a, poll_interval=0.005)
        proc_a = _FakePopen(["tart", "run", "vm-r24-cap"], pid=919191)
        attempts_a = 0

        def _transient_probe_a(
            pid: int, *, timeout: float = 2.0
        ) -> tuple[Any, dict[str, str] | None]:
            nonlocal attempts_a
            _ = (pid, timeout)
            attempts_a += 1
            if attempts_a == 1:
                return ("error", None)
            return ("alive", dict(valid_fp))

        monkeypatch.setattr(mac_tart_vm, "_probe_os_process_identity", _transient_probe_a)
        captured_a = drv_a._capture_owned_child_fingerprint(
            proc_a, vm_name="vm-r24-cap", deadline=time.monotonic() + 5.0
        )
        assert captured_a == valid_fp
        assert attempts_a == 2

        # (b) All 3 spawn-time probes fail transiently, boot fails IP, and finalization's
        #     bounded fallback succeeds while `proc` is STILL alive -> persisted in ledger!
        paths_b = SimboxPaths(home=tmp_path / "home-r24-5b")
        store_b = (tmp_path / "store-r24-5b").resolve()
        store_b.mkdir()
        vm_running_b = False

        def _fake_run_b(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r24-cap",
                                "State": "running" if vm_running_b else "stopped",
                                "Running": vm_running_b,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, returncode=1, stderr="simulated IP failure")
            if argv[1] == "stop":
                return _completed(argv, returncode=1, stderr="simulated stop failure")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_b)
        drv_b = MacTartVmDriver(paths=paths_b, tart_home=store_b, poll_interval=0.005)
        proc_b = _FakePopen(["tart", "run", "vm-r24-cap"], pid=929292, exit_on_terminate=False)

        def _spawn_b(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running_b
            vm_running_b = True
            return proc_b

        monkeypatch.setattr(drv_b, "_spawn_tart_run", _spawn_b)
        probe_calls_b = 0

        def _fail_spawn_succeed_finalize(
            pid: int, *, timeout: float = 2.0
        ) -> tuple[Any, dict[str, str] | None]:
            nonlocal probe_calls_b
            _ = (pid, timeout)
            probe_calls_b += 1
            if probe_calls_b <= 3:
                return ("error", None)
            return ("alive", dict(valid_fp))

        monkeypatch.setattr(mac_tart_vm, "_probe_os_process_identity", _fail_spawn_succeed_finalize)
        # Prevent `proc.kill()` inside `_terminate_spawned_proc` from reaping `proc_b` so
        # `proc_b` remains alive when `_finalize_failed_boot_reservation` runs!
        monkeypatch.setattr(drv_b, "_terminate_spawned_proc", lambda _p, **_kw: False)
        res_b = drv_b.boot_device("vm-r24-cap", boot_timeout=10.0)
        assert res_b.ok is False
        assert probe_calls_b == 4
        key_b = drv_b._sla_reservation_key("vm-r24-cap")
        entry_b = _read_sla_ledger(paths_b)["reservations"][key_b]
        assert entry_b["cleanup_retry_needed"] is True
        assert entry_b["child_pid"] == 929292
        assert entry_b["child_fingerprint"] == valid_fp

        # (c) Negative control: if `proc` has already exited, capture returns None (never
        #     backfills from a bare PID after process exit!).
        proc_dead = _FakePopen(["tart", "run", "vm-r24-cap"], pid=939393)
        proc_dead.terminate()
        monkeypatch.setattr(
            mac_tart_vm,
            "_probe_os_process_identity",
            lambda _pid, *, timeout=2.0: (_ for _ in ()).throw(
                AssertionError("must not probe an already-exited proc handle")
            ),
        )
        assert (
            drv_a._capture_owned_child_fingerprint(
                proc_dead, vm_name="vm-r24-cap", deadline=time.monotonic() + 5.0
            )
            is None
        )

    def test_shared_fixture_isolates_boot_device_from_host_proc_and_ps(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R24 #6: under the shared autouse fixture, `_FakePopen` boots NEVER read host
        `/proc` or spawn `ps`."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        real_read = mac_tart_vm.read_bounded_regular_bytes

        def _forbid_proc_read(path: Path, max_bytes: int) -> bytes:
            if str(path).startswith("/proc/"):
                raise AssertionError(f"Test leaked to host procfs: {path}")
            return real_read(path, max_bytes)

        monkeypatch.setattr(mac_tart_vm, "read_bounded_regular_bytes", _forbid_proc_read)
        monkeypatch.setattr(
            mac_tart_vm.subprocess,
            "run",
            lambda *args, **kwargs: (_ for _ in ()).throw(
                AssertionError(f"Test leaked to host subprocess.run: {args}")
            ),
        )
        paths = SimboxPaths(home=tmp_path / "home-r24-6")
        store = (tmp_path / "store-r24-6").resolve()
        store.mkdir()
        vm_running = False

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r24-iso",
                                "State": "running" if vm_running else "stopped",
                                "Running": vm_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.180\n")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        drv = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        proc = _FakePopen(["tart", "run", "vm-r24-iso"], pid=os.getpid())

        def _spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running
            vm_running = True
            return proc

        monkeypatch.setattr(drv, "_spawn_tart_run", _spawn)
        res = drv.boot_device("vm-r24-iso", boot_timeout=10.0)
        assert res.ok is True

    def test_expired_failed_boot_retires_once_child_positively_gone_and_adopts_replacement(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R25 #1: once failed boot A's child is ALREADY positively confirmed gone (zero
        signals sent) AND `expires_at <= now` while an external replacement owns the running VM,
        retire ONLY A's old token without signaling the replacement and adopt (`already_running`).
        Keep blocking when A's child is still alive, inconclusive, unknown, or pre-expiry."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        real_kill = os.kill
        past = time.time() - 600.0
        future = time.time() + 600.0

        # (a) Cross-process `"dead"` AND `"mismatch"` (PID reused) past `expires_at` while an
        #     external replacement owns `running=True` -> zero signals, retire A, `already_running`!
        for case_name, probe_result in (
            ("dead", ("dead", None)),
            (
                "mismatch",
                (
                    "alive",
                    {
                        "start": "ps-utc:Sun Dec 14 03:00:00 2026",
                        "argv": ["/usr/bin/python3", "unrelated.py"],
                    },
                ),
            ),
        ):
            paths = SimboxPaths(home=tmp_path / f"home-r25-1a-{case_name}")
            store = (tmp_path / f"store-r25-1a-{case_name}").resolve()
            store.mkdir()
            drv = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
            fs_id = mac_tart_vm._stat_store_fs_identity(store)
            vm_name = f"vm-r25-rep-{case_name}"
            key = drv._sla_reservation_key(vm_name, tart_home=store, store_fs_id=fs_id)
            old_pid = 818181
            old_fp = {
                "start": "ps-utc:Sun Dec 14 01:00:00 2026",
                "argv": ["/opt/homebrew/bin/tart", "run", "--no-graphics", vm_name],
            }
            _write_sla_ledger(
                paths,
                {
                    key: {
                        "tart_home": str(store),
                        "store_dev": fs_id[0] if fs_id else None,
                        "store_ino": fs_id[1] if fs_id else None,
                        "vm_name": vm_name,
                        "pid": os.getpid(),
                        "child_pid": old_pid,
                        "child_fingerprint": old_fp,
                        "token": f"aa25bb25cc25dd25ee25{len(case_name):012x}",
                        "prior_state": "stopped",
                        "cleanup_interrupted": True,
                        "cleanup_retry_needed": True,
                        "acquired_at": past - 120.0,
                        "expires_at": past,
                    }
                },
            )

            def _forbid_any_signal(
                pid: int, sig: int, *, _p: int = old_pid, _case: str = case_name
            ) -> None:
                if pid == _p:
                    if sig == 0:
                        if _case == "dead":
                            raise ProcessLookupError(errno.ESRCH, "dead")
                        return
                    pytest.fail(f"MUST NEVER signal {_case} PID {pid} with sig={sig}!")
                real_kill(pid, sig)

            def _fake_run_rep(
                argv: list[str], *, _vm: str = vm_name, **_kw: Any
            ) -> subprocess.CompletedProcess[str]:
                if argv[1] == "list":
                    return _completed(
                        argv,
                        stdout=_tart_list_payload(
                            [
                                {
                                    "Source": "local",
                                    "Name": _vm,
                                    "State": "running",
                                    "Running": True,
                                }
                            ]
                        ),
                    )
                pytest.fail(f"Unexpected tart command: {argv}")

            monkeypatch.setattr(mac_tart_vm.os, "kill", _forbid_any_signal)
            monkeypatch.setattr(
                mac_tart_vm,
                "_probe_os_process_identity",
                lambda pid, *, timeout=2.0, _p=old_pid, _res=probe_result: (
                    _res if pid == _p else ("dead", None)
                ),
            )
            monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_rep)
            res = drv.boot_device(vm_name, boot_timeout=10.0)
            assert res.ok is True
            assert res.data["lifecycle_transition"] == "already_running"
            assert _read_sla_ledger(paths)["reservations"] == {}

        # (a2) Pre-expiry control: if `now < expires_at` even when A's child is dead, do NOT
        #      retire while `Running: true` (protects against brief teardown lag)!
        paths_pre = SimboxPaths(home=tmp_path / "home-r25-1-pre")
        store_pre = (tmp_path / "store-r25-1-pre").resolve()
        store_pre.mkdir()
        drv_pre = MacTartVmDriver(paths=paths_pre, tart_home=store_pre, poll_interval=0.005)
        fs_pre = mac_tart_vm._stat_store_fs_identity(store_pre)
        key_pre = drv_pre._sla_reservation_key(
            "vm-r25-pre", tart_home=store_pre, store_fs_id=fs_pre
        )
        _write_sla_ledger(
            paths_pre,
            {
                key_pre: {
                    "tart_home": str(store_pre),
                    "store_dev": fs_pre[0] if fs_pre else None,
                    "store_ino": fs_pre[1] if fs_pre else None,
                    "vm_name": "vm-r25-pre",
                    "pid": os.getpid(),
                    "child_pid": 828282,
                    "child_fingerprint": {
                        "start": "ps-utc:Sun Dec 14 01:00:00 2026",
                        "argv": ["/opt/homebrew/bin/tart", "run", "--no-graphics", "vm-r25-pre"],
                    },
                    "token": "bb25cc25dd25ee25ff25001122334455",
                    "prior_state": "stopped",
                    "cleanup_interrupted": True,
                    "cleanup_retry_needed": True,
                    "acquired_at": time.time() - 5.0,
                    "expires_at": future,
                }
            },
        )
        monkeypatch.setattr(
            mac_tart_vm, "_probe_os_process_identity", lambda _p, *, timeout=2.0: ("dead", None)
        )
        monkeypatch.setattr(
            mac_tart_vm,
            "run_bounded",
            lambda argv, **_kw: (
                _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r25-pre",
                                "State": "running",
                                "Running": True,
                            }
                        ]
                    ),
                )
                if argv[1] == "list"
                else pytest.fail(f"Unexpected tart command: {argv}")
            ),
        )
        with pytest.raises(FabricError, match="already has an active startup reservation"):
            drv_pre.boot_device("vm-r25-pre", boot_timeout=10.0)
        assert key_pre in _read_sla_ledger(paths_pre)["reservations"]

        # (b) A's child STILL alive (`"match"`) past `expires_at`, terminated in this call,
        #     VM stays `running=True` -> MUST NOT retire (returns False, rejects boot)!
        paths_b = SimboxPaths(home=tmp_path / "home-r25-1b")
        store_b = (tmp_path / "store-r25-1b").resolve()
        store_b.mkdir()
        drv_b = MacTartVmDriver(paths=paths_b, tart_home=store_b, poll_interval=0.005)
        fs_b = mac_tart_vm._stat_store_fs_identity(store_b)
        key_b = drv_b._sla_reservation_key("vm-r25-alive", tart_home=store_b, store_fs_id=fs_b)
        alive_pid_b = 838383
        fp_b = {
            "start": "ps-utc:Sun Dec 14 01:00:00 2026",
            "argv": ["/opt/homebrew/bin/tart", "run", "--no-graphics", "vm-r25-alive"],
        }
        _write_sla_ledger(
            paths_b,
            {
                key_b: {
                    "tart_home": str(store_b),
                    "store_dev": fs_b[0] if fs_b else None,
                    "store_ino": fs_b[1] if fs_b else None,
                    "vm_name": "vm-r25-alive",
                    "pid": os.getpid(),
                    "child_pid": alive_pid_b,
                    "child_fingerprint": fp_b,
                    "token": "cc25dd25ee25ff250011223344556677",
                    "prior_state": "stopped",
                    "cleanup_interrupted": True,
                    "cleanup_retry_needed": True,
                    "acquired_at": past - 120.0,
                    "expires_at": past,
                }
            },
        )
        child_alive_b = True
        sigs_b: list[tuple[int, int]] = []

        def _kill_b(pid: int, sig: int) -> None:
            nonlocal child_alive_b
            if pid == alive_pid_b:
                sigs_b.append((pid, sig))
                if sig == 0:
                    if not child_alive_b:
                        raise ProcessLookupError(errno.ESRCH, "dead")
                    return
                child_alive_b = False
                return
            real_kill(pid, sig)

        monkeypatch.setattr(mac_tart_vm.os, "kill", _kill_b)
        monkeypatch.setattr(
            mac_tart_vm,
            "_probe_os_process_identity",
            lambda pid, *, timeout=2.0: (
                ("alive", dict(fp_b)) if (pid == alive_pid_b and child_alive_b) else ("dead", None)
            ),
        )
        monkeypatch.setattr(
            mac_tart_vm,
            "run_bounded",
            lambda argv, **_kw: (
                _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r25-alive",
                                "State": "running",
                                "Running": True,
                            }
                        ]
                    ),
                )
                if argv[1] == "list"
                else pytest.fail(f"Unexpected tart command: {argv}")
            ),
        )
        with pytest.raises(FabricError, match="already has an active startup reservation"):
            drv_b.boot_device("vm-r25-alive", boot_timeout=10.0)
        assert (alive_pid_b, signal.SIGTERM) in sigs_b
        assert key_b in _read_sla_ledger(paths_b)["reservations"]

        # (c) Past `expires_at` with `"inconclusive"` probe OR `child_pid=None` -> retains A's
        #     token, sends ZERO signals, rejects boot!
        for case_c, cpid_c, cfp_c in (
            (
                "inconclusive",
                848484,
                {
                    "start": "ps-utc:Sun Dec 14 01:00:00 2026",
                    "argv": ["/opt/homebrew/bin/tart", "run", "--no-graphics", "vm-r25-c"],
                },
            ),
            ("no_child", None, None),
        ):
            paths_c = SimboxPaths(home=tmp_path / f"home-r25-1c-{case_c}")
            store_c = (tmp_path / f"store-r25-1c-{case_c}").resolve()
            store_c.mkdir()
            drv_c = MacTartVmDriver(paths=paths_c, tart_home=store_c, poll_interval=0.005)
            fs_c = mac_tart_vm._stat_store_fs_identity(store_c)
            key_c = drv_c._sla_reservation_key("vm-r25-c", tart_home=store_c, store_fs_id=fs_c)
            entry_c: dict[str, Any] = {
                "tart_home": str(store_c),
                "store_dev": fs_c[0] if fs_c else None,
                "store_ino": fs_c[1] if fs_c else None,
                "vm_name": "vm-r25-c",
                "pid": os.getpid(),
                "token": f"dd25ee25ff2500112233{len(case_c):012x}",
                "prior_state": "stopped",
                "cleanup_interrupted": True,
                "cleanup_retry_needed": True,
                "acquired_at": past - 120.0,
                "expires_at": past,
            }
            if cpid_c is not None:
                entry_c["child_pid"] = cpid_c
            if cfp_c is not None:
                entry_c["child_fingerprint"] = cfp_c
            _write_sla_ledger(paths_c, {key_c: entry_c})

            def _kill_c(pid: int, sig: int, *, _cp: int | None = cpid_c) -> None:
                if _cp is not None and pid == _cp:
                    if sig == 0:
                        return
                    pytest.fail(f"Unexpected nonzero signal {sig} to PID {pid}")
                real_kill(pid, sig)

            monkeypatch.setattr(mac_tart_vm.os, "kill", _kill_c)
            monkeypatch.setattr(
                mac_tart_vm,
                "_probe_os_process_identity",
                lambda _p, *, timeout=2.0: ("error", None),
            )
            monkeypatch.setattr(
                mac_tart_vm,
                "run_bounded",
                lambda argv, **_kw: (
                    _completed(
                        argv,
                        stdout=_tart_list_payload(
                            [
                                {
                                    "Source": "local",
                                    "Name": "vm-r25-c",
                                    "State": "running",
                                    "Running": True,
                                }
                            ]
                        ),
                    )
                    if argv[1] == "list"
                    else pytest.fail(f"Unexpected tart command: {argv}")
                ),
            )
            with pytest.raises(FabricError, match="already has an active startup reservation"):
                drv_c.boot_device("vm-r25-c", boot_timeout=10.0)
            assert key_c in _read_sla_ledger(paths_c)["reservations"]

    def test_darwin_procargs2_preserves_spaces_in_tart_binary_path_and_rejects_legacy_command_only(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R25 #2: XNU `KERN_PROCARGS2` parsing preserves exact NUL-separated `argv`
        including spaces in `/Volumes/Build Tools/bin/tart`, rejects malformed buffers, round-trips
        through SLA ledger persistence, and treats legacy `command`-only fingerprints as
        `inconclusive` without signaling."""
        # (a) Pure-Python `_parse_darwin_procargs2_buffer` exact layout + corrupt/truncated checks.
        spaced_argv = [
            "/Volumes/Build Tools/bin/tart",
            "run",
            "--no-graphics",
            "--suspendable",
            "my-vm",
        ]
        good_buf = (
            struct.pack("=i", len(spaced_argv))
            + b"/Volumes/Build Tools/bin/tart\x00\x00\x00\x00"
            + b"\x00".join(a.encode("utf-8") for a in spaced_argv)
            + b"\x00PATH=/usr/bin\x00HOME=/Users/ci\x00"
        )
        assert mac_tart_vm._parse_darwin_procargs2_buffer(good_buf) == spaced_argv
        assert mac_tart_vm._parse_darwin_procargs2_buffer(b"") is None
        assert mac_tart_vm._parse_darwin_procargs2_buffer(struct.pack("=i", 0) + b"/x\x00") is None
        assert (
            mac_tart_vm._parse_darwin_procargs2_buffer(struct.pack("=i", 2048) + b"/x\x00") is None
        )
        assert (
            mac_tart_vm._parse_darwin_procargs2_buffer(struct.pack("=i", 2) + b"no-nul-exec")
            is None
        )
        assert (
            mac_tart_vm._parse_darwin_procargs2_buffer(struct.pack("=i", 1) + b"\x00\x00a\x00")
            is None
        )
        assert (
            mac_tart_vm._parse_darwin_procargs2_buffer(
                struct.pack("=i", 3) + b"/bin/tart\x00\x00/bin/tart\x00run\x00"
            )
            is None
        )

        # (b) Darwin `_probe_os_process_identity` + `_capture_owned_child_fingerprint` +
        #     ledger persistence + `_verify_process_fingerprint` with spaces in binary path!
        monkeypatch.setattr(mac_tart_vm.sys, "platform", "darwin")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/bin/ps" if name == "ps" else None,
        )
        monkeypatch.setattr(
            mac_tart_vm.subprocess,
            "run",
            lambda argv, **_kw: _completed(argv, stdout="S+ Sun Dec 14 01:00:00 2026\n"),
        )
        monkeypatch.setattr(
            mac_tart_vm,
            "_read_darwin_procargs2",
            lambda _pid: ("alive", mac_tart_vm._parse_darwin_procargs2_buffer(good_buf)),
        )
        monkeypatch.setattr(
            mac_tart_vm, "_probe_os_process_identity", _REAL_PROBE_OS_PROCESS_IDENTITY
        )
        paths = SimboxPaths(home=tmp_path / "home-r25-2")
        store = (tmp_path / "store-r25-2").resolve()
        store.mkdir()
        drv = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        proc = _FakePopen(spaced_argv, pid=747474)
        captured = drv._capture_owned_child_fingerprint(
            proc, vm_name="my-vm", deadline=time.monotonic() + 5.0
        )
        assert captured == {
            "start": "ps-utc:Sun Dec 14 01:00:00 2026",
            "argv": spaced_argv,
        }
        # Persist and reload from `tart-sla.json`, then verify exact match & rejections.
        fs_id = mac_tart_vm._stat_store_fs_identity(store)
        key = drv._sla_reservation_key("my-vm", tart_home=store, store_fs_id=fs_id)
        now = time.time()
        _write_sla_ledger(
            paths,
            {
                key: {
                    "tart_home": str(store),
                    "store_dev": fs_id[0] if fs_id else None,
                    "store_ino": fs_id[1] if fs_id else None,
                    "vm_name": "my-vm",
                    "pid": os.getpid(),
                    "child_pid": 747474,
                    "child_fingerprint": captured,
                    "token": "ee25ff2500112233445566778899aabb",
                    "acquired_at": now,
                    "expires_at": now + 120.0,
                }
            },
        )
        with drv._sla_lock(timeout=5.0):
            loaded, _, _ = drv._load_and_reconcile_sla_ledger(now=now)
        reloaded_fp = loaded[key]["child_fingerprint"]
        assert reloaded_fp == captured
        assert (
            mac_tart_vm._verify_process_fingerprint(747474, reloaded_fp, vm_name="my-vm") == "match"
        )
        assert (
            mac_tart_vm._verify_process_fingerprint(747474, reloaded_fp, vm_name="other-vm")
            == "mismatch"
        )
        # CR R26 #3: isolate `actual_argv == exp_argv` independently of PID, start token,
        # executable path, and VM name (both argvs pass `_command_matches_tart_run_vm`!).
        no_suspendable_argv = ["/Volumes/Build Tools/bin/tart", "run", "--no-graphics", "my-vm"]
        assert mac_tart_vm._command_matches_tart_run_vm(no_suspendable_argv, "my-vm")
        monkeypatch.setattr(
            mac_tart_vm,
            "_read_darwin_procargs2",
            lambda _pid: ("alive", list(no_suspendable_argv)),
        )
        assert (
            mac_tart_vm._verify_process_fingerprint(747474, reloaded_fp, vm_name="my-vm")
            == "mismatch"
        )

        # (c) Legacy `command`-only fingerprint loads without crashing AND classifies as
        #     `inconclusive` on live PID (never falsely matching or signaling!).
        legacy_cmd_fp = {
            "start": "ps-utc:Sun Dec 14 01:00:00 2026",
            "command": "/Volumes/Build Tools/bin/tart run --no-graphics my-vm",
        }
        _write_sla_ledger(
            paths,
            {
                key: {
                    "tart_home": str(store),
                    "store_dev": fs_id[0] if fs_id else None,
                    "store_ino": fs_id[1] if fs_id else None,
                    "vm_name": "my-vm",
                    "pid": os.getpid(),
                    "child_pid": 747474,
                    "child_fingerprint": legacy_cmd_fp,
                    "token": "ff2500112233445566778899aabbccdd",
                    "acquired_at": now,
                    "expires_at": now + 120.0,
                }
            },
        )
        with drv._sla_lock(timeout=5.0):
            loaded_legacy, _, _ = drv._load_and_reconcile_sla_ledger(now=now)
        assert loaded_legacy[key]["child_fingerprint"] == legacy_cmd_fp
        real_kill = os.kill
        monkeypatch.setattr(
            mac_tart_vm.os,
            "kill",
            lambda pid, sig: (
                None
                if (pid == 747474 and sig == 0)
                else (
                    pytest.fail(f"Unexpected nonzero signal {sig}")
                    if pid == 747474
                    else real_kill(pid, sig)
                )
            ),
        )
        assert (
            mac_tart_vm._verify_process_fingerprint(
                747474, loaded_legacy[key]["child_fingerprint"], vm_name="my-vm"
            )
            == "inconclusive"
        )

    def test_terminate_spawned_proc_rechecks_deadline_before_every_signal(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R25 #3: `_terminate_spawned_proc` re-checks remaining `deadline` immediately before
        `os.killpg(SIGTERM)`, `proc.terminate()`, `os.killpg(SIGKILL)`, and `proc.kill()`."""
        drv = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "home-r25-3"), poll_interval=0.005)
        clock = [100.0]
        monkeypatch.setattr(mac_tart_vm.time, "monotonic", lambda: clock[0])

        class _FakeSubprocessPopen(subprocess.Popen[bytes]):
            def __init__(self, pid: int) -> None:
                self.pid = pid
                self.returncode: int | None = None
                self.terminated = False
                self.killed = False

            def poll(self) -> int | None:
                return self.returncode

            def terminate(self) -> None:
                self.terminated = True

            def kill(self) -> None:
                self.killed = True

            def wait(self, timeout: float | None = None) -> int:
                raise subprocess.TimeoutExpired(["tart"], timeout or 0.0)

        # (a) `os.getpgid()` consumes remaining budget -> NEITHER killpg NOR terminate runs!
        pg_pid = 757575
        killpg_calls: list[tuple[int, int]] = []

        def _getpgid_expires(pid: int) -> int:
            clock[0] = 105.0  # Past deadline=102.0!
            return pid

        monkeypatch.setattr(mac_tart_vm.os, "getpgid", _getpgid_expires)
        monkeypatch.setattr(mac_tart_vm.os, "getpgrp", lambda: 1)
        monkeypatch.setattr(
            mac_tart_vm.os,
            "killpg",
            lambda pid, sig: killpg_calls.append((pid, sig)),
        )
        proc_a = _FakeSubprocessPopen(pg_pid)
        assert drv._terminate_spawned_proc(proc_a, deadline=102.0) is False
        assert killpg_calls == []
        assert proc_a.terminated is False
        assert proc_a.killed is False

        # (b) `os.killpg(SIGTERM)` consumes remaining budget -> `proc.terminate()` MUST NOT run!
        clock[0] = 200.0
        killpg_calls.clear()
        monkeypatch.setattr(mac_tart_vm.os, "getpgid", lambda pid: pid)

        def _killpg_expires_on_term(pid: int, sig: int) -> None:
            killpg_calls.append((pid, sig))
            clock[0] = 205.0  # Past deadline=202.0!

        monkeypatch.setattr(mac_tart_vm.os, "killpg", _killpg_expires_on_term)
        proc_b = _FakeSubprocessPopen(pg_pid)
        assert drv._terminate_spawned_proc(proc_b, deadline=202.0) is False
        assert killpg_calls == [(pg_pid, signal.SIGTERM)]
        assert proc_b.terminated is False
        assert proc_b.killed is False

        # (c) `os.killpg(SIGKILL)` consumes remaining budget -> `proc.kill()` MUST NOT run!
        clock[0] = 300.0
        killpg_calls.clear()

        def _killpg_expires_on_kill(pid: int, sig: int) -> None:
            killpg_calls.append((pid, sig))
            if sig == signal.SIGKILL:
                clock[0] = 310.0  # Past deadline=305.0!

        monkeypatch.setattr(mac_tart_vm.os, "killpg", _killpg_expires_on_kill)
        proc_c = _FakeSubprocessPopen(pg_pid)
        assert drv._terminate_spawned_proc(proc_c, deadline=305.0) is False
        assert killpg_calls == [(pg_pid, signal.SIGTERM), (pg_pid, signal.SIGKILL)]
        assert proc_c.terminated is True
        assert proc_c.killed is False

    def test_duplicate_reservation_hint_never_directs_operator_to_owner_pid_when_child_pid_unknown(
        self,
    ) -> None:
        """CR R25 #4: when `child_pid` is absent, duplicate-reservation hints MUST state the Tart
        child PID is unknown and NEVER direct the operator to inspect/terminate `owner_pid`."""
        owner_pid = 987654
        for prior_state in ("suspended", "stopped"):
            err_unknown = MacTartVmDriver._build_duplicate_reservation_error(
                "vm-r25-hint",
                {
                    "pid": owner_pid,
                    "prior_state": prior_state,
                    "cleanup_interrupted": True,
                    "cleanup_retry_needed": True,
                },
            )
            hint = err_unknown.hint or ""
            assert "Tart child PID is unknown" in hint
            assert "'vm-r25-hint'" in hint
            assert str(owner_pid) not in hint
            assert "owner PID" not in hint
            if prior_state == "suspended":
                assert "avoid 'tart stop'" in hint

            # Positive control: when `child_pid` IS known, hint still names `child PID <pid>`.
            err_known = MacTartVmDriver._build_duplicate_reservation_error(
                "vm-r25-hint",
                {
                    "pid": owner_pid,
                    "child_pid": 543210,
                    "prior_state": prior_state,
                    "cleanup_interrupted": True,
                    "cleanup_retry_needed": True,
                },
            )
            hint_known = err_known.hint or ""
            assert "child PID 543210" in hint_known
            assert str(owner_pid) not in hint_known

    def test_confirmed_start_time_mismatch_survives_unreadable_argv_and_retires_expired_boot(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R26 #1: when `argv` read fails (e.g. `EPERM`/`EACCES` on another user's reused PID
        for XNU `KERN_PROCARGS2` or Linux `/proc/<pid>/cmdline`), preserve the confirmed start
        token so a DIFFERENT start time classifies as `mismatch` (retiring an expired failed-boot
        reservation without signaling so replacement is adopted) while SAME start time classifies
        as `inconclusive` (retaining reservation with zero signals)."""
        monkeypatch.setattr(
            mac_tart_vm, "_probe_os_process_identity", _REAL_PROBE_OS_PROCESS_IDENTITY
        )
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: {
                "tart": "/opt/homebrew/bin/tart",
                "ps": "/bin/ps",
            }.get(name),
        )
        real_kill = os.kill
        reused_pid = 858585
        exp_darwin_fp: dict[str, Any] = {
            "start": "ps-utc:Sun Dec 14 01:00:00 2026",
            "argv": ["/opt/homebrew/bin/tart", "run", "--no-graphics", "vm-r26-perm"],
        }

        # (a) Darwin: `ps` returns a DIFFERENT start token while `_read_darwin_procargs2` fails
        #     with `("error", None)` -> `_verify_process_fingerprint` returns `"mismatch"` with
        #     ZERO signals AND expired failed-boot reservation retires so replacement is adopted!
        monkeypatch.setattr(mac_tart_vm.sys, "platform", "darwin")
        monkeypatch.setattr(
            mac_tart_vm.subprocess,
            "run",
            lambda argv, **_kw: _completed(argv, stdout="S+ Sun Dec 14 04:00:00 2026\n"),
        )
        monkeypatch.setattr(mac_tart_vm, "_read_darwin_procargs2", lambda _pid: ("error", None))
        st_diff, fp_diff = _REAL_PROBE_OS_PROCESS_IDENTITY(reused_pid, timeout=1.0)
        assert st_diff == "alive"
        assert fp_diff == {"start": "ps-utc:Sun Dec 14 04:00:00 2026", "argv": None}
        assert (
            mac_tart_vm._verify_process_fingerprint(
                reused_pid, exp_darwin_fp, vm_name="vm-r26-perm"
            )
            == "mismatch"
        )

        paths_a = SimboxPaths(home=tmp_path / "home-r26-1a")
        store_a = (tmp_path / "store-r26-1a").resolve()
        store_a.mkdir()
        drv_a = MacTartVmDriver(paths=paths_a, tart_home=store_a, poll_interval=0.005)
        fs_a = mac_tart_vm._stat_store_fs_identity(store_a)
        key_a = drv_a._sla_reservation_key("vm-r26-perm", tart_home=store_a, store_fs_id=fs_a)
        past = time.time() - 600.0
        _write_sla_ledger(
            paths_a,
            {
                key_a: {
                    "tart_home": str(store_a),
                    "store_dev": fs_a[0] if fs_a else None,
                    "store_ino": fs_a[1] if fs_a else None,
                    "vm_name": "vm-r26-perm",
                    "pid": os.getpid(),
                    "child_pid": reused_pid,
                    "child_fingerprint": exp_darwin_fp,
                    "token": "aa26bb26cc26dd26ee26ff2600112233",
                    "prior_state": "stopped",
                    "cleanup_interrupted": True,
                    "cleanup_retry_needed": True,
                    "acquired_at": past - 120.0,
                    "expires_at": past,
                }
            },
        )

        def _forbid_kill(pid: int, sig: int) -> None:
            if pid == reused_pid:
                if sig == 0:
                    return
                pytest.fail(f"MUST NEVER signal reused PID {pid} with sig={sig}")
            real_kill(pid, sig)

        def _list_only_running(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r26-perm",
                                "State": "running",
                                "Running": True,
                            }
                        ]
                    ),
                )
            pytest.fail(f"Unexpected tart command: {argv}")

        monkeypatch.setattr(mac_tart_vm.os, "kill", _forbid_kill)
        monkeypatch.setattr(mac_tart_vm, "run_bounded", _list_only_running)
        res_a = drv_a.boot_device("vm-r26-perm", boot_timeout=10.0)
        assert res_a.ok is True
        assert res_a.data["lifecycle_transition"] == "already_running"
        assert _read_sla_ledger(paths_a)["reservations"] == {}

        # (b) Darwin same-start control: `ps` returns SAME start token while
        #     `_read_darwin_procargs2` returns `("error", None)` -> `"inconclusive"` with ZERO
        #     signals and reservation retained!
        monkeypatch.setattr(
            mac_tart_vm.subprocess,
            "run",
            lambda argv, **_kw: _completed(argv, stdout="S+ Sun Dec 14 01:00:00 2026\n"),
        )
        assert (
            mac_tart_vm._verify_process_fingerprint(
                reused_pid, exp_darwin_fp, vm_name="vm-r26-perm"
            )
            == "inconclusive"
        )
        _write_sla_ledger(
            paths_a,
            {
                key_a: {
                    "tart_home": str(store_a),
                    "store_dev": fs_a[0] if fs_a else None,
                    "store_ino": fs_a[1] if fs_a else None,
                    "vm_name": "vm-r26-perm",
                    "pid": os.getpid(),
                    "child_pid": reused_pid,
                    "child_fingerprint": exp_darwin_fp,
                    "token": "bb26cc26dd26ee26ff26001122334455",
                    "prior_state": "stopped",
                    "cleanup_interrupted": True,
                    "cleanup_retry_needed": True,
                    "acquired_at": past - 120.0,
                    "expires_at": past,
                }
            },
        )
        with pytest.raises(FabricError, match="already has an active startup reservation"):
            drv_a.boot_device("vm-r26-perm", boot_timeout=10.0)
        assert key_a in _read_sla_ledger(paths_a)["reservations"]

        # (c) Linux symmetry: `/proc/<pid>/stat` readable while `/proc/<pid>/cmdline` raises
        #     `PermissionError(EACCES)` -> different `start_ticks` returns `"mismatch"`, same
        #     `start_ticks` returns `"inconclusive"`!
        monkeypatch.setattr(mac_tart_vm.sys, "platform", "linux")
        real_read_bytes = mac_tart_vm.read_bounded_regular_bytes
        fake_linux_ticks = [99999]

        def _fake_proc_read(path: Path, max_bytes: int) -> bytes:
            if path == Path(f"/proc/{reused_pid}/stat"):
                # 20 fields after ')': state + 18 numeric fields + start_ticks at index 19.
                rest = " ".join(["S"] + ["0"] * 18 + [str(fake_linux_ticks[0])])
                return f"{reused_pid} (other) {rest}\n".encode()
            if path == Path(f"/proc/{reused_pid}/cmdline"):
                raise PermissionError(errno.EACCES, "Permission denied")
            return real_read_bytes(path, max_bytes)

        monkeypatch.setattr(mac_tart_vm, "read_bounded_regular_bytes", _fake_proc_read)
        exp_linux_fp: dict[str, Any] = {
            "start": "linux:12345",
            "argv": ["/opt/homebrew/bin/tart", "run", "--no-graphics", "vm-r26-perm"],
        }
        assert (
            mac_tart_vm._verify_process_fingerprint(reused_pid, exp_linux_fp, vm_name="vm-r26-perm")
            == "mismatch"
        )
        fake_linux_ticks[0] = 12345
        assert (
            mac_tart_vm._verify_process_fingerprint(reused_pid, exp_linux_fp, vm_name="vm-r26-perm")
            == "inconclusive"
        )

    def test_immediate_boot_rollback_never_calls_tart_stop_and_preserves_concurrent_suspend(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R26 #2: immediate `_cleanup_failed_boot()` NEVER calls name-based `tart stop`
        (even when `prior_state == 'stopped'`). If a concurrent `suspend_device()` completes and
        exits `tart run` before `tart ip` fails, rollback preserves the newly saved suspended
        session; if the owned child refuses to exit, rollback retains `cleanup_retry_needed=True`
        without calling `tart stop`."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # (a) Cold boot (`prior_state="stopped"`) reaches running -> concurrent suspend saves
        #     `state="suspended", running=False` and exits `tart run` (`_returncode = 0`) ->
        #     `tart ip` fails -> immediate rollback NEVER calls `tart stop`, confirms not running,
        #     preserves saved suspended session, and releases reservation cleanly!
        paths_a = SimboxPaths(home=tmp_path / "home-r26-2a")
        store_a = (tmp_path / "store-r26-2a").resolve()
        store_a.mkdir()
        vm_state_a = "stopped"
        vm_running_a = False
        proc_a = _FakePopen(["tart", "run", "vm-r26-conc"])

        def _fake_run_a(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal vm_state_a, vm_running_a
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r26-conc",
                                "State": vm_state_a,
                                "Running": vm_running_a,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                # Concurrent `suspend_device()` saves session and causes `tart run` to exit 0!
                vm_state_a = "suspended"
                vm_running_a = False
                proc_a._returncode = 0
                return _completed(argv, returncode=1, stderr="vm suspended before ip lease")
            if argv[1] == "stop":
                pytest.fail("immediate boot rollback MUST NEVER invoke name-based 'tart stop'!")
            pytest.fail(f"Unexpected tart command: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_a)
        drv_a = MacTartVmDriver(paths=paths_a, tart_home=store_a, poll_interval=0.005)

        def _spawn_a(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_state_a, vm_running_a
            vm_state_a = "running"
            vm_running_a = True
            return proc_a

        monkeypatch.setattr(drv_a, "_spawn_tart_run", _spawn_a)
        res_a = drv_a.boot_device("vm-r26-conc", boot_timeout=10.0)
        assert res_a.ok is False
        assert res_a.data["cleanup_attempted"] is True
        assert res_a.data["cleanup_succeeded"] is True
        assert vm_state_a == "suspended"
        assert proc_a.terminated is False  # Already exited cleanly on suspend!
        assert _read_sla_ledger(paths_a)["reservations"] == {}

        # (b) Owned child stays live and refuses to exit during immediate rollback -> NEVER calls
        #     `tart stop`, keeps stop veto (`published_live=True`), and schedules
        #     `cleanup_retry_needed=True`!
        paths_b = SimboxPaths(home=tmp_path / "home-r26-2b")
        store_b = (tmp_path / "store-r26-2b").resolve()
        store_b.mkdir()
        vm_running_b = False

        def _fake_run_b(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r26-stuck",
                                "State": "running" if vm_running_b else "stopped",
                                "Running": vm_running_b,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, returncode=1, stderr="simulated IP failure")
            if argv[1] == "stop":
                pytest.fail("immediate boot rollback MUST NEVER invoke name-based 'tart stop'!")
            pytest.fail(f"Unexpected tart command: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_b)
        drv_b = MacTartVmDriver(paths=paths_b, tart_home=store_b, poll_interval=0.005)
        proc_b = _FakePopen(["tart", "run", "vm-r26-stuck"], exit_on_terminate=False)

        def _spawn_b(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running_b
            vm_running_b = True
            return proc_b

        monkeypatch.setattr(drv_b, "_spawn_tart_run", _spawn_b)
        monkeypatch.setattr(drv_b, "_terminate_spawned_proc", lambda _p, **_kw: False)
        res_b = drv_b.boot_device("vm-r26-stuck", boot_timeout=10.0)
        assert res_b.ok is False
        assert res_b.data["cleanup_succeeded"] is False
        assert res_b.data["published_live"] is True
        key_b = drv_b._sla_reservation_key("vm-r26-stuck")
        assert _read_sla_ledger(paths_b)["reservations"][key_b]["cleanup_retry_needed"] is True

    def test_second_keyboard_interrupt_during_release_readback_preserves_stop_veto_in_topology(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R17 #3: a second KeyboardInterrupt interrupting readback inside
        `_resolve_interrupted_release_state` still propagates AND leaves `published_live=True`
        so topology NEVER queues `stop_device`."""
        tart_home = (tmp_path / "tart-home-double-ki-readback").resolve()
        (tart_home / "vms").mkdir(parents=True)
        _write_fake_tart_vm_config(tart_home, "vm-2ki-rb")
        paths = SimboxPaths(home=tmp_path / "home")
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

        vm_running = False
        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            if argv[1] == "--version":
                return _completed(argv, stdout="2.24.0\n")
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-2ki-rb",
                                "State": "running" if vm_running else "stopped",
                                "Running": vm_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.95\n")
            if argv[1] == "stop":
                raise AssertionError(
                    "topology rollback MUST NOT invoke tart stop when readback was interrupted!"
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, tart_home=tart_home, poll_interval=0.005)
        live_proc = _FakePopen(["tart", "run", "vm-2ki-rb"])

        def _fake_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running
            vm_running = True
            return live_proc

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)

        real_atomic_write = mac_tart_vm.atomic_write_bytes
        real_fsync_strict = mac_tart_vm._fsync_dir_strict
        ki_armed = False

        def _arm_first_ki(path: Path, data: bytes, *, mode: int | None = None) -> None:
            nonlocal ki_armed
            real_atomic_write(path, data, mode=mode)
            if path.name == "tart-sla.json" and b'"reservations": {}' in data:
                ki_armed = True

        def _raise_first_ki(directory: Path) -> None:
            nonlocal ki_armed
            if ki_armed:
                ki_armed = False
                raise KeyboardInterrupt("first interrupt during release sync")
            real_fsync_strict(directory)

        def _raise_second_ki_in_readback(*_args: Any, **_kwargs: Any) -> Any:
            raise KeyboardInterrupt("second interrupt during release readback")

        monkeypatch.setattr(mac_tart_vm, "atomic_write_bytes", _arm_first_ki)
        monkeypatch.setattr(mac_tart_vm, "_fsync_dir_strict", _raise_first_ki)
        monkeypatch.setattr(driver, "_inspect_sla_reservation_state", _raise_second_ki_in_readback)

        stop_calls: list[str] = []
        monkeypatch.setattr(driver, "stop_device", lambda name, **_kw: stop_calls.append(name))

        registry = DriverRegistry()
        registry.register(driver)
        spec = SimboxProjectSpec(
            project_name="tart-2ki-rb-proj",
            devices=(
                DeviceSpec(
                    name="vm-2ki-rb",
                    platform="macos",
                    preset="macos-26-base",
                    backend=BackendKind.MAC_TART_VM,
                ),
            ),
        )
        with pytest.raises(
            KeyboardInterrupt, match="second interrupt during release readback"
        ) as ki:
            apply_topology(spec, paths=paths, registry=registry, record_provenance=False)

        tr = getattr(ki.value, "boot_transition", {})
        assert tr["published_live"] is True
        assert tr["release_outcome"] == "inconclusive"
        assert live_proc.terminated is False
        assert stop_calls == []
        assert all(cmd[1] != "stop" for cmd in seen_cmds)

    def test_boot_device_outer_boundary_attaches_context_on_keyboard_interrupt_in_cleanup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Outer boot_device except boundary attaches context even if cleanup is interrupted."""
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        vm_running = False

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-ki",
                                "State": "running" if vm_running else "stopped",
                                "Running": vm_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                raise KeyboardInterrupt("first interrupt during ip wait")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)

        def _fake_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running
            vm_running = True
            return _FakePopen(argv)

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)

        def _interrupt_cleanup(*_args: Any, **_kwargs: Any) -> bool:
            raise KeyboardInterrupt("second interrupt inside cleanup")

        monkeypatch.setattr(driver, "_cleanup_failed_boot", _interrupt_cleanup)

        with pytest.raises(KeyboardInterrupt, match="second interrupt inside cleanup") as exc_info:
            driver.boot_device("vm-ki", boot_timeout=5.0)

        exc = exc_info.value
        assert getattr(exc, "boot_op_id", None) is not None
        transition = getattr(exc, "boot_transition", None)
        assert isinstance(transition, dict)
        assert transition["device"] == "vm-ki"
        assert transition["did_transition"] is True
        assert transition["partial_boot"] is True
        assert transition["cleanup_attempted"] is True
        assert transition["cleanup_succeeded"] is False
        assert driver._active_boot_transitions == {}

    def test_boot_device_pre_spawn_failure_keeps_attempted_false(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Confirmed pre-spawn OSError keeps attempted=False so ownership is never assumed."""
        from simbox.fabric.protocol import reconcile_boot_ownership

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
                                "Name": "vm-nospawn",
                                "State": "stopped",
                                "Running": False,
                            }
                        ]
                    ),
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)

        def _fail_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            raise FileNotFoundError("tart binary vanished before spawn")

        monkeypatch.setattr(driver, "_spawn_tart_run", _fail_spawn)

        res = driver.boot_device("vm-nospawn", boot_timeout=5.0)
        assert res.ok is False
        assert res.data["did_transition"] is False
        assert res.data["partial_boot"] is False
        assert res.data["boot_transition"]["attempted"] is False
        assert res.data["boot_transition"]["cleanup_attempted"] is False
        assert res.data["boot_transition"]["cleanup_succeeded"] is None
        started_by_us, already_booted, uncertain, unknown = reconcile_boot_ownership(
            driver,
            boot_res=res,
            boot_exc=None,
            created_by_ensure=True,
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
        assert res.data["cleanup_succeeded"] is True
        assert ["/opt/homebrew/bin/tart", "stop", "vm-postip"] not in seen_cmds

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

        # The operation that actually started vm-a must still own it even after vm-b updated
        # the shared driver.last_boot_transition ledger!
        assert reconcile_boot_ownership(
            driver,
            boot_res=res_a,
            boot_exc=None,
            created_by_ensure=False,
        ) == (True, False, False, False)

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

        # Call 1 (admission list) got <= 5.0s; Call 2 (poll list) got ONLY remaining 2.0s;
        # Call 3 (rollback confirmation list) STILL ran with its own positive cleanup budget (30s)!
        list_timeouts = [t for cmd, t in recorded_timeouts if cmd == "list"]
        assert list_timeouts[0] == pytest.approx(5.0)
        assert list_timeouts[1] == pytest.approx(2.0)
        assert len(list_timeouts) == 3
        assert list_timeouts[2] == pytest.approx(30.0)
        assert [t for cmd, t in recorded_timeouts if cmd == "stop"] == []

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
        # extends its lease before terminating the owned child (never calling `tart stop`) so
        # no replacement boot can evict it.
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
        assert owned_proc.terminated is True
        assert stop_calls == []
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
        """CR R2 body 1834 + R3 body: deterministic controlled-clock release-timeout test."""
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # Controlled monotonic clock: immune to slow CI runners.
        now_box = [1000.0]
        monkeypatch.setattr(mac_tart_vm.time, "monotonic", lambda: now_box[0])

        vm_running = False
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
                # Advance clock so exactly 1.0s remains out of the 10.0s boot_timeout
                # right at the startup reservation-release boundary.
                now_box[0] = 1009.0
                return _completed(argv, stdout="192.168.64.77\n")
            if argv[1] == "stop":
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        # Default sla_lock_timeout is 30s; boot_timeout is 10s.
        driver = MacTartVmDriver(paths=paths, sla_lock_timeout=30.0, poll_interval=0.005)

        def _stop_vm_rel() -> None:
            nonlocal vm_running
            vm_running = False

        fake_proc = _FakePopen(["tart", "run", "vm-rel"], on_terminate=_stop_vm_rel)

        def _fake_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running
            vm_running = True
            return fake_proc

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)

        # Spy on `_sla_lock` calls:
        # 1) Admission lock acquisition (timeout=10.0) -> succeeds.
        # 2) Post-spawn child_pid persistence (timeout=10.0 remaining budget) -> succeeds.
        # 3) Startup reservation release (timeout=1.0 remaining budget!) -> times out!
        # 4) Cleanup ownership verification (separate cleanup budget) -> succeeds.
        # 5) Cleanup reservation release (separate default SLA budget) -> succeeds.
        real_sla_lock = driver._sla_lock
        observed_lock_timeouts: list[float | None] = []

        @contextlib.contextmanager
        def _spy_sla_lock(*, timeout: float | None = None) -> Iterator[None]:
            observed_lock_timeouts.append(timeout)
            call_idx = len(observed_lock_timeouts)
            if call_idx == 3:
                now_box[0] = 1010.5
                raise FabricError(
                    f"Timed out after {timeout}s waiting for Tart SLA lock (contended)"
                )
            with real_sla_lock(timeout=timeout):
                yield

        monkeypatch.setattr(driver, "_sla_lock", _spy_sla_lock)

        res = driver.boot_device("vm-rel", boot_timeout=10.0)

        assert res.ok is False
        assert "Timed out" in res.detail
        assert res.data["partial_boot"] is True
        assert fake_proc.terminated is True
        assert ["/opt/homebrew/bin/tart", "stop", "vm-rel"] not in seen_cmds
        assert _read_sla_ledger(paths)["reservations"] == {}

        # Verify exact budgets passed to each `_sla_lock` acquisition:
        assert len(observed_lock_timeouts) == 5
        assert observed_lock_timeouts[0] == pytest.approx(10.0)  # admission
        assert observed_lock_timeouts[1] == pytest.approx(10.0)  # post-spawn child_pid update
        assert observed_lock_timeouts[2] == pytest.approx(1.0)  # startup release remaining budget!
        assert observed_lock_timeouts[3] == pytest.approx(30.0)  # cleanup ownership check budget
        assert observed_lock_timeouts[4] is None  # cleanup release uses default 30s SLA budget

    def test_boot_device_interrupted_rollback_finalizes_reservation_safely(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R14 #10: second KeyboardInterrupt during rollback cannot strand or breach SLA."""
        paths = SimboxPaths(home=tmp_path / "home")
        store = (tmp_path / "store").resolve()
        store.mkdir()
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # Part A: Second KeyboardInterrupt escapes `_cleanup_failed_boot()` while child is STILL
        # ALIVE -> reservation is retained with `cleanup_interrupted=True` + `child_pid` so a
        # replacement cannot violate SLA, yet this SAME long-lived process recovers as soon as
        # `child_pid` exits!
        fake_child_pid = 992001
        child_alive = True
        real_kill = os.kill

        def _fake_kill(pid: int, sig: int) -> None:
            if sig == 0 and pid == fake_child_pid:
                if not child_alive:
                    raise ProcessLookupError(errno.ESRCH, "No such process")
                return
            real_kill(pid, sig)

        monkeypatch.setattr(mac_tart_vm.os, "kill", _fake_kill)

        vm_state = {"vm-ki": False, "vm-other": True, "vm-third": False}
        interrupt_on_ip = True

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": name,
                                "State": "running" if running else "stopped",
                                "Running": running,
                            }
                            for name, running in sorted(vm_state.items())
                        ]
                    ),
                )
            if argv[1] == "ip":
                if interrupt_on_ip:
                    raise KeyboardInterrupt("first interrupt during tart ip")
                return _completed(argv, stdout="192.168.64.88\n")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        live_proc = _FakePopen(["tart", "run", "vm-ki"], pid=fake_child_pid)

        def _spawn_part_a(argv: list[str], **_kw: Any) -> _FakePopen:
            vm_state[argv[-1]] = True
            return live_proc

        def _interrupt_cleanup(*_args: Any, **_kwargs: Any) -> bool:
            raise KeyboardInterrupt("second interrupt inside cleanup")

        monkeypatch.setattr(driver, "_spawn_tart_run", _spawn_part_a)
        monkeypatch.setattr(driver, "_cleanup_failed_boot", _interrupt_cleanup)

        with pytest.raises(KeyboardInterrupt, match="second interrupt") as exc_info:
            driver.boot_device("vm-ki", boot_timeout=5.0)
        # Outer exception-attachment boundary and transition retirement stay intact.
        assert hasattr(exc_info.value, "boot_op_id")
        assert driver._active_boot_transitions == {}

        # Reservation MUST remain marked `cleanup_interrupted=True` with `child_pid`.
        res_key_ki = driver._sla_reservation_key("vm-ki")
        ledger_after_ki = _read_sla_ledger(paths)["reservations"]
        assert res_key_ki in ledger_after_ki
        assert ledger_after_ki[res_key_ki]["cleanup_interrupted"] is True
        assert ledger_after_ki[res_key_ki]["child_pid"] == fake_child_pid

        # While `fake_child_pid` is still alive:
        # 1) Retrying vm-ki fails closed (even if vm-ki stopped reporting running).
        vm_state["vm-ki"] = False
        with pytest.raises(FabricError, match="already has an active startup reservation"):
            driver.boot_device("vm-ki", boot_timeout=5.0)
        # 2) Booting vm-third alongside running vm-other is rejected at the 2-VM SLA cap!
        with pytest.raises(FabricError, match="Apple macOS SLA"):
            driver.boot_device("vm-third", boot_timeout=5.0)

        # Once `fake_child_pid` exits — while this SAME caller process (os.getpid()) stays alive —
        # reconciliation reaps the handle, prunes the interrupted reservation, and retry succeeds!
        child_alive = False
        live_proc._returncode = -15
        interrupt_on_ip = False

        def _spawn_retry(argv: list[str], **_kw: Any) -> _FakePopen:
            vm_state[argv[-1]] = True
            return _FakePopen(argv, pid=fake_child_pid + 1)

        monkeypatch.setattr(driver, "_spawn_tart_run", _spawn_retry)
        res_retry = driver.boot_device("vm-ki", boot_timeout=5.0)
        assert res_retry.ok is True
        assert driver._unreaped_procs == []
        assert _read_sla_ledger(paths)["reservations"] == {}

        # Part B: Second KeyboardInterrupt escapes `_cleanup_failed_boot()` AFTER child exit is
        # confirmed (`proc.poll() is not None`) AND VM is confirmed stopped -> `finally:` releases
        # ONLY our reservation token immediately, leaving unrelated reservations intact!
        vm_state["vm-ki"] = False
        vm_state["vm-other"] = False
        interrupt_on_ip = True
        exited_proc = _FakePopen(["tart", "run", "vm-ki"], pid=fake_child_pid + 10)
        other_key = driver._sla_reservation_key("vm-other")
        driver._save_sla_ledger(
            {
                other_key: {
                    "tart_home": str(store),
                    "vm_name": "vm-other",
                    "pid": os.getpid(),
                    "token": "unrelated-live-token",
                    "acquired_at": time.time(),
                    "expires_at": time.time() + 120.0,
                }
            },
            known_stores=[str(store)],
        )

        def _spawn_part_b(argv: list[str], **_kw: Any) -> _FakePopen:
            vm_state[argv[-1]] = True
            return exited_proc

        def _interrupt_after_child_exit(*_args: Any, **_kwargs: Any) -> bool:
            # Child died and VM stopped right before second KeyboardInterrupt interrupted cleanup.
            exited_proc._returncode = -15
            vm_state["vm-ki"] = False
            raise KeyboardInterrupt("second interrupt after child exited")

        monkeypatch.setattr(driver, "_spawn_tart_run", _spawn_part_b)
        monkeypatch.setattr(driver, "_cleanup_failed_boot", _interrupt_after_child_exit)

        with pytest.raises(KeyboardInterrupt, match="second interrupt after child exited"):
            driver.boot_device("vm-ki", boot_timeout=5.0)

        remaining_after_b = _read_sla_ledger(paths)["reservations"]
        assert res_key_ki not in remaining_after_b
        assert remaining_after_b[other_key]["token"] == "unrelated-live-token"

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

        now_mono = [1000.0]
        suspend_dispatched = [False]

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
                suspend_dispatched[0] = True
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        def _fake_sleep(delay: float) -> None:
            now_mono[0] += max(delay, 0.005)

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        monkeypatch.setattr(mac_tart_vm.time, "monotonic", lambda: now_mono[0])
        monkeypatch.setattr(mac_tart_vm.time, "sleep", _fake_sleep)
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)
        res = driver.suspend_device("vm-stuck", timeout=0.03)
        assert suspend_dispatched[0] is True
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

    @pytest.mark.parametrize("epilogue_exit", [False, True])
    def test_concurrent_suspend_blocks_failed_boot_rollback_until_save_completes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, epilogue_exit: bool
    ) -> None:
        """CR R27 #1a: rollback WAITS on `tart-suspend.lock` during an accepted async suspend save
        and observes clean child exit + `Running: false` with ZERO signals and saved state."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        class _CleanEpiloguePopen(_FakePopen):
            """Simulates `tart run` finishing its final exit epilogue during `proc.wait()`."""

            def wait(self, timeout: float | None = None) -> int:
                self.wait_calls.append(timeout)
                if self._returncode is None:
                    self._returncode = 0
                return self._returncode

        suffix = "epilogue" if epilogue_exit else "exited"
        paths = SimboxPaths(home=tmp_path / f"home-r27-1-{suffix}")
        store = (tmp_path / f"store-r27-1-{suffix}").resolve()
        store.mkdir()
        vm_name = f"vm-r27-conc-{suffix}"

        state_lock = threading.Lock()
        vm_state = "stopped"
        vm_running = False
        ip_reached = threading.Event()
        suspend_in_save = threading.Event()
        rollback_contended = threading.Event()
        save_polls = 0
        saw_signaled_during_save = False
        boot_tid_box: list[int] = []

        proc: _FakePopen = (
            _CleanEpiloguePopen(["tart", "run", vm_name])
            if epilogue_exit
            else _FakePopen(["tart", "run", vm_name])
        )

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal vm_state, vm_running, save_polls, saw_signaled_during_save
            if argv[1] == "list":
                with state_lock:
                    cur_state = vm_state
                    cur_running = vm_running
                    in_save = suspend_in_save.is_set() and cur_running
                if in_save:
                    # Hold `tart-suspend.lock` until rollback's nonblocking `flock` ACTUALLY
                    # hits `BlockingIOError` on `tart-suspend.lock`!
                    assert rollback_contended.wait(timeout=5.0)
                    save_polls += 1
                    if save_polls == 1:
                        time.sleep(0.03)
                        if proc.terminated or proc.killed:
                            saw_signaled_during_save = True
                    else:
                        with state_lock:
                            vm_state = "suspended"
                            vm_running = False
                            if not epilogue_exit:
                                proc._returncode = 0
                        cur_state = "suspended"
                        cur_running = False
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_name,
                                "State": cur_state,
                                "Running": cur_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                ip_reached.set()
                assert suspend_in_save.wait(timeout=5.0)
                return _completed(argv, returncode=1, stderr="simulated IP failure")
            if argv[1] == "suspend":
                suspend_in_save.set()
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        drv_boot = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        drv_susp = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        suspend_lock_path = drv_boot._vm_suspend_lock_path(store, vm_name)

        def _spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_state, vm_running
            with state_lock:
                vm_state = "running"
                vm_running = True
            return proc

        monkeypatch.setattr(drv_boot, "_spawn_tart_run", _spawn)

        real_flock = mac_tart_vm.fcntl.flock

        def _spy_flock(fd: int, op: int) -> None:
            try:
                real_flock(fd, op)
            except BlockingIOError:
                if (
                    suspend_in_save.is_set()
                    and boot_tid_box
                    and threading.get_ident() == boot_tid_box[0]
                    and op == (fcntl.LOCK_EX | fcntl.LOCK_NB)
                    and suspend_lock_path.exists()
                    and os.fstat(fd).st_ino == os.stat(suspend_lock_path).st_ino
                ):
                    rollback_contended.set()
                raise

        monkeypatch.setattr(mac_tart_vm.fcntl, "flock", _spy_flock)

        boot_holder: list[Any] = []
        susp_holder: list[Any] = []
        errors: list[BaseException] = []

        def _run_boot() -> None:
            boot_tid_box.append(threading.get_ident())
            try:
                boot_holder.append(drv_boot.boot_device(vm_name, boot_timeout=10.0))
            except BaseException as exc:
                errors.append(exc)

        def _run_suspend() -> None:
            try:
                assert ip_reached.wait(timeout=5.0)
                susp_holder.append(drv_susp.suspend_device(vm_name, timeout=10.0))
            except BaseException as exc:
                errors.append(exc)

        t_boot = threading.Thread(target=_run_boot)
        t_susp = threading.Thread(target=_run_suspend)
        t_boot.start()
        t_susp.start()
        t_boot.join(timeout=10.0)
        t_susp.join(timeout=10.0)
        assert not t_boot.is_alive() and not t_susp.is_alive()
        assert errors == []

        boot_res = boot_holder[0]
        susp_res = susp_holder[0]
        assert susp_res.ok is True
        assert susp_res.data["state"] == "suspended"
        assert susp_res.data["running"] is False
        assert boot_res.ok is False
        assert boot_res.data["cleanup_succeeded"] is True
        assert saw_signaled_during_save is False
        assert proc.terminated is False
        assert proc.killed is False
        assert vm_state == "suspended"
        assert _read_sla_ledger(paths)["reservations"] == {}
        pending_path = drv_susp._vm_suspend_pending_path(store, vm_name)
        assert not pending_path.exists()

    def test_timed_out_suspend_leaves_pending_marker_blocking_immediate_and_deferred_rollback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R27 #1b: timed-out `suspend_device()` leaves durable `suspend_pending` on disk; both
        immediate rollback and deferred recovery refuse to signal while `Running: true`, wait/retry
        until save finishes, then clear the marker and retire cleanly with ZERO signals."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # (a) Immediate rollback waits on durable `suspend_pending` from timed-out suspend,
        #     and a retry `suspend_device()` NEVER resends `tart suspend` while `accepted`!
        paths_a = SimboxPaths(home=tmp_path / "home-r27-2a")
        store_a = (tmp_path / "store-r27-2a").resolve()
        store_a.mkdir()
        vm_name_a = "vm-r27-tmo-imm"
        vm_state_a = "running"
        vm_running_a = True
        suspend_calls_a = 0
        clock_a = {"now": 5000.0}
        real_monotonic = mac_tart_vm.time.monotonic
        real_sleep = mac_tart_vm.time.sleep
        monkeypatch.setattr(mac_tart_vm.time, "monotonic", lambda: clock_a["now"])
        monkeypatch.setattr(
            mac_tart_vm.time, "sleep", lambda s: clock_a.__setitem__("now", clock_a["now"] + s)
        )
        list_calls_a = 0

        def _fake_run_susp_a(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal suspend_calls_a, list_calls_a
            if argv[1] == "list":
                list_calls_a += 1
                # Deterministic timeout ONLY after Tart accepted `suspend` (or on retry poll).
                if suspend_calls_a >= 1 and list_calls_a >= 2:
                    clock_a["now"] += 10.0
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_name_a,
                                "State": vm_state_a,
                                "Running": vm_running_a,
                            }
                        ]
                    ),
                )
            if argv[1] == "suspend":
                suspend_calls_a += 1
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_susp_a)
        drv_a = MacTartVmDriver(paths=paths_a, tart_home=store_a, poll_interval=0.005)
        tmo_res = drv_a.suspend_device(vm_name_a, timeout=5.0)
        assert tmo_res.ok is False
        assert tmo_res.data["timed_out"] is True
        assert suspend_calls_a == 1
        marker_a = drv_a._vm_suspend_pending_path(store_a, vm_name_a)
        assert marker_a.is_file()
        assert json.loads(marker_a.read_text(encoding="utf-8"))["state"] == "accepted"

        # Retry `suspend_device()` while `accepted` is on disk MUST NOT call `tart suspend`
        # again, polls the existing save directly, and preserves the `accepted` marker on timeout!
        list_calls_a = 0
        retry_tmo = drv_a.suspend_device(vm_name_a, timeout=5.0)
        assert retry_tmo.ok is False
        assert retry_tmo.data["timed_out"] is True
        assert suspend_calls_a == 1
        assert marker_a.is_file()
        assert json.loads(marker_a.read_text(encoding="utf-8"))["state"] == "accepted"

        # Restore real monotonic/sleep before immediate rollback + subsequent subcases.
        monkeypatch.setattr(mac_tart_vm.time, "monotonic", real_monotonic)
        monkeypatch.setattr(mac_tart_vm.time, "sleep", real_sleep)

        # Immediate rollback sees `suspend_pending` on disk -> polls with ZERO signals until save
        # completes on poll #3, then clears `suspend_pending` and returns True with zero signals!
        proc_a = _FakePopen(["tart", "run", vm_name_a])
        wait_polls_a = 0

        def _fake_run_rb_a(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal wait_polls_a, vm_state_a, vm_running_a
            if argv[1] == "list":
                wait_polls_a += 1
                assert proc_a.terminated is False and proc_a.killed is False
                if wait_polls_a >= 3:
                    vm_state_a = "suspended"
                    vm_running_a = False
                    proc_a._returncode = 0
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_name_a,
                                "State": vm_state_a,
                                "Running": vm_running_a,
                            }
                        ]
                    ),
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_rb_a)
        cleaned_a = drv_a._cleanup_failed_boot(
            "/opt/homebrew/bin/tart",
            vm_name_a,
            proc_a,
            prior_state="stopped",
            running_confirmed=True,
            reservation_token=None,
            tart_home=store_a,
            store_fs_id=mac_tart_vm._stat_store_fs_identity(store_a),
            ownership_confirmed=True,
        )
        assert cleaned_a is True
        assert wait_polls_a == 3
        assert proc_a.terminated is False
        assert proc_a.killed is False
        assert not marker_a.exists()

        # (b) Deferred cross-process recovery sees `suspend_pending` while `Running: true` ->
        #     ZERO signals and keeps retry record; once save finishes (`Running: false,
        #     State: "suspended"`), clears marker and retires reservation with ZERO signals!
        paths_b = SimboxPaths(home=tmp_path / "home-r27-2b")
        store_b = (tmp_path / "store-r27-2b").resolve()
        store_b.mkdir()
        vm_name_b = "vm-r27-tmo-def"
        drv_b = MacTartVmDriver(paths=paths_b, tart_home=store_b, poll_interval=0.005)
        fs_b = mac_tart_vm._stat_store_fs_identity(store_b)
        assert fs_b is not None
        res_key_b = drv_b._sla_reservation_key(vm_name_b, tart_home=store_b, store_fs_id=fs_b)
        fake_fp_b = {
            "start": "ps-utc:Mon Dec 14 03:00:00 2026",
            "argv": ["/opt/homebrew/bin/tart", "run", "--no-graphics", vm_name_b],
        }
        _write_sla_ledger(
            paths_b,
            {
                res_key_b: {
                    "vm_name": vm_name_b,
                    "tart_home": str(store_b),
                    "store_dev": fs_b[0],
                    "store_ino": fs_b[1],
                    "pid": os.getpid(),
                    "child_pid": 998877,
                    "child_fingerprint": fake_fp_b,
                    "prior_state": "stopped",
                    "token": "ab" * 16,
                    "created_at": time.time(),
                    "expires_at": time.time() + 180.0,
                    "cleanup_retry_needed": True,
                }
            },
        )
        marker_b = drv_b._write_vm_suspend_pending(
            store_b, vm_name_b, store_fs_id=fs_b, state="accepted"
        )
        assert marker_b.is_file()

        vm_state_b = "running"
        vm_running_b = True
        child_alive_b = True
        real_kill_b = mac_tart_vm.os.kill
        kills_b: list[tuple[int, int]] = []

        def _forbid_kill_b(pid: int, sig: int) -> None:
            if sig == 0:
                if pid == 998877:
                    if not child_alive_b:
                        raise ProcessLookupError(errno.ESRCH, "No such process")
                    return
                real_kill_b(pid, sig)
                return
            kills_b.append((pid, sig))
            raise AssertionError(f"Deferred recovery must not signal during suspend: {(pid, sig)}")

        monkeypatch.setattr(mac_tart_vm.os, "kill", _forbid_kill_b)
        monkeypatch.setattr(
            mac_tart_vm,
            "_probe_os_process_identity",
            lambda pid, *, timeout=2.0: (
                ("alive", dict(fake_fp_b)) if (pid == 998877 and child_alive_b) else ("dead", None)
            ),
        )

        def _fake_run_b(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_name_b,
                                "State": vm_state_b,
                                "Running": vm_running_b,
                            }
                        ]
                    ),
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_b)
        drv_b._reconcile_stale_sla_reservations(
            tart_bin="/opt/homebrew/bin/tart", deadline=time.monotonic() + 5.0
        )
        assert kills_b == []
        assert marker_b.is_file()
        assert res_key_b in _read_sla_ledger(paths_b)["reservations"]

        # Async save finishes -> deferred recovery clears `suspend_pending`, verifies dead child
        # with ZERO signals, and retires the reservation cleanly!
        vm_state_b = "suspended"
        vm_running_b = False
        child_alive_b = False
        drv_b._reconcile_stale_sla_reservations(
            tart_bin="/opt/homebrew/bin/tart", deadline=time.monotonic() + 5.0
        )
        assert kills_b == []
        assert not marker_b.exists()
        assert _read_sla_ledger(paths_b)["reservations"] == {}

        # Marker-free control with the EXACT same valid fingerprint proves the signal stub IS
        # reached when no suspend marker is present!
        vm_state_b = "running"
        vm_running_b = True
        child_alive_b = True
        _write_sla_ledger(
            paths_b,
            {
                res_key_b: {
                    "vm_name": vm_name_b,
                    "tart_home": str(store_b),
                    "store_dev": fs_b[0],
                    "store_ino": fs_b[1],
                    "pid": os.getpid(),
                    "child_pid": 998877,
                    "child_fingerprint": fake_fp_b,
                    "prior_state": "stopped",
                    "token": "cd" * 16,
                    "created_at": time.time(),
                    "expires_at": time.time() + 180.0,
                    "cleanup_retry_needed": True,
                }
            },
        )
        control_kills_b: list[tuple[int, int]] = []

        def _record_kill_b(pid: int, sig: int) -> None:
            nonlocal child_alive_b, vm_running_b, vm_state_b
            if sig == 0:
                if pid == 998877:
                    if not child_alive_b:
                        raise ProcessLookupError(errno.ESRCH, "No such process")
                    return
                real_kill_b(pid, sig)
                return
            control_kills_b.append((pid, sig))
            if pid == 998877:
                child_alive_b = False
                vm_running_b = False
                vm_state_b = "stopped"

        monkeypatch.setattr(mac_tart_vm.os, "kill", _record_kill_b)
        drv_b._reconcile_stale_sla_reservations(
            tart_bin="/opt/homebrew/bin/tart", deadline=time.monotonic() + 5.0
        )
        assert control_kills_b == [(998877, signal.SIGTERM)]
        assert _read_sla_ledger(paths_b)["reservations"] == {}

        # (c) Fresh `tart suspend` exception retains `invoking` marker; fresh rc=1 clears it!
        paths_c = SimboxPaths(home=tmp_path / "home-r27-2c")
        store_c = (tmp_path / "store-r27-2c").resolve()
        store_c.mkdir()
        drv_c = MacTartVmDriver(paths=paths_c, tart_home=store_c, poll_interval=0.005)
        mode_c = "raise"

        def _fake_run_c(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r27-c",
                                "State": "running",
                                "Running": True,
                            }
                        ]
                    ),
                )
            if argv[1] == "suspend":
                if mode_c == "raise":
                    raise FabricError("simulated tart suspend CLI timeout")
                return _completed(argv, returncode=1, stderr="not suspendable")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_c)
        with pytest.raises(FabricError, match="simulated tart suspend CLI timeout"):
            drv_c.suspend_device("vm-r27-c", timeout=5.0)
        marker_c = drv_c._vm_suspend_pending_path(store_c, "vm-r27-c")
        assert marker_c.is_file()
        assert json.loads(marker_c.read_text(encoding="utf-8"))["state"] == "dispatch"

        # Clear marker and verify a fresh non-zero exit does NOT leave a marker behind.
        marker_c.unlink()
        mode_c = "rc1"
        res_c = drv_c.suspend_device("vm-r27-c", timeout=5.0)
        assert res_c.ok is False
        assert not marker_c.exists()

    def test_rollback_acquiring_suspend_lock_first_blocks_concurrent_suspend_until_stopped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R27 #1c (reverse order): rollback acquires `tart-suspend.lock` first; concurrent
        `suspend_device()` waits until rollback terminates `proc`, sees `stopped`, and NEVER
        sends `tart suspend` to the dying VM."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        paths = SimboxPaths(home=tmp_path / "home-r27-3")
        store = (tmp_path / "store-r27-3").resolve()
        store.mkdir()
        vm_name = "vm-r27-rev"

        state_lock = threading.Lock()
        vm_state = "stopped"
        vm_running = False
        rollback_holds_lock = threading.Event()
        suspend_started = threading.Event()
        suspend_cmds: list[list[str]] = []

        def _on_term() -> None:
            nonlocal vm_state, vm_running
            rollback_holds_lock.set()
            assert suspend_started.wait(timeout=5.0)
            # Keep holding `tart-suspend.lock` briefly so `suspend_device()` blocks on flock.
            time.sleep(0.04)
            with state_lock:
                vm_state = "stopped"
                vm_running = False

        proc = _FakePopen(["tart", "run", vm_name], on_terminate=_on_term)

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                with state_lock:
                    cur_state = vm_state
                    cur_running = vm_running
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_name,
                                "State": cur_state,
                                "Running": cur_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, returncode=1, stderr="simulated IP failure")
            if argv[1] == "suspend":
                suspend_cmds.append(list(argv))
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        drv_boot = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        drv_susp = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)

        def _spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_state, vm_running
            with state_lock:
                vm_state = "running"
                vm_running = True
            return proc

        monkeypatch.setattr(drv_boot, "_spawn_tart_run", _spawn)

        boot_holder: list[Any] = []
        susp_holder: list[Any] = []
        errors: list[BaseException] = []

        def _run_boot() -> None:
            try:
                boot_holder.append(drv_boot.boot_device(vm_name, boot_timeout=10.0))
            except BaseException as exc:
                errors.append(exc)

        def _run_suspend() -> None:
            try:
                assert rollback_holds_lock.wait(timeout=5.0)
                suspend_started.set()
                susp_holder.append(drv_susp.suspend_device(vm_name, timeout=10.0))
            except BaseException as exc:
                errors.append(exc)

        t_boot = threading.Thread(target=_run_boot)
        t_susp = threading.Thread(target=_run_suspend)
        t_boot.start()
        t_susp.start()
        t_boot.join(timeout=10.0)
        t_susp.join(timeout=10.0)
        assert not t_boot.is_alive() and not t_susp.is_alive()
        assert errors == []

        assert boot_holder[0].ok is False
        assert boot_holder[0].data["cleanup_succeeded"] is True
        assert proc.terminated is True
        assert susp_holder[0].ok is False
        assert susp_holder[0].data["state"] == "stopped"
        assert suspend_cmds == []
        assert _read_sla_ledger(paths)["reservations"] == {}

    def test_slow_suspend_exceeding_rollback_timeout_defers_and_retires_without_deadlock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R27 #1d: slow suspend outliving rollback's timeout causes immediate rollback to time
        out on `tart-suspend.lock` with ZERO signals, keeping `published_live=True` and
        `cleanup_retry_needed=True`; once suspend completes and releases `tart-suspend.lock`, its
        post-lock `_reconcile_stale_sla_reservations()` retires the reservation with ZERO deadlock
        and ZERO signals."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        paths = SimboxPaths(home=tmp_path / "home-r27-4")
        store = (tmp_path / "store-r27-4").resolve()
        store.mkdir()
        vm_name = "vm-r27-slow"

        state_lock = threading.Lock()
        vm_state = "stopped"
        vm_running = False
        ip_reached = threading.Event()
        suspend_holding_lock = threading.Event()
        allow_suspend_finish = threading.Event()

        proc = _FakePopen(["tart", "run", vm_name])

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal vm_state, vm_running
            if argv[1] == "list":
                with state_lock:
                    cur_state = vm_state
                    cur_running = vm_running
                    waiting_for_boot = suspend_holding_lock.is_set() and cur_running
                if waiting_for_boot:
                    # Keep holding `tart-suspend.lock` until main thread confirms immediate
                    # rollback timed out AND persisted `cleanup_retry_needed=True`!
                    assert allow_suspend_finish.wait(timeout=5.0)
                    with state_lock:
                        vm_state = "suspended"
                        vm_running = False
                        proc._returncode = 0
                    cur_state = "suspended"
                    cur_running = False
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_name,
                                "State": cur_state,
                                "Running": cur_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                ip_reached.set()
                assert suspend_holding_lock.wait(timeout=5.0)
                return _completed(argv, returncode=1, stderr="simulated IP failure")
            if argv[1] == "suspend":
                suspend_holding_lock.set()
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        # Short rollback budget (0.12s) so immediate rollback deterministically times out on
        # `tart-suspend.lock` while `suspend_device()` holds it!
        drv_boot = MacTartVmDriver(
            paths=paths, tart_home=store, tart_timeout=0.12, poll_interval=0.005
        )
        drv_susp = MacTartVmDriver(
            paths=paths, tart_home=store, tart_timeout=10.0, poll_interval=0.005
        )

        def _spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_state, vm_running
            with state_lock:
                vm_state = "running"
                vm_running = True
            return proc

        monkeypatch.setattr(drv_boot, "_spawn_tart_run", _spawn)

        boot_holder: list[Any] = []
        susp_holder: list[Any] = []
        errors: list[BaseException] = []

        def _run_boot() -> None:
            try:
                boot_holder.append(drv_boot.boot_device(vm_name, boot_timeout=10.0))
            except BaseException as exc:
                errors.append(exc)

        def _run_suspend() -> None:
            try:
                assert ip_reached.wait(timeout=5.0)
                susp_holder.append(drv_susp.suspend_device(vm_name, timeout=10.0))
            except BaseException as exc:
                errors.append(exc)

        t_boot = threading.Thread(target=_run_boot)
        t_susp = threading.Thread(target=_run_suspend)
        t_boot.start()
        t_susp.start()
        try:
            t_boot.join(timeout=10.0)
            assert not t_boot.is_alive()
            assert errors == []

            # Verify rollback timed out cleanly WITHOUT signaling and persisted retry metadata
            # WHILE `suspend_device()` is still holding `tart-suspend.lock`!
            boot_res = boot_holder[0]
            assert boot_res.ok is False
            assert boot_res.data["published_live"] is True
            assert boot_res.data["cleanup_succeeded"] is False
            assert proc.terminated is False
            assert proc.killed is False
            ledger_mid = _read_sla_ledger(paths)["reservations"]
            res_key = drv_boot._sla_reservation_key(vm_name)
            assert ledger_mid[res_key]["cleanup_retry_needed"] is True
        finally:
            allow_suspend_finish.set()
            t_susp.join(timeout=10.0)

        assert not t_susp.is_alive()
        assert errors == []

        susp_res = susp_holder[0]
        assert susp_res.ok is True
        assert susp_res.data["state"] == "suspended"
        assert susp_res.data["running"] is False
        assert proc.terminated is False
        assert proc.killed is False
        assert _read_sla_ledger(paths)["reservations"] == {}
        assert not drv_susp._vm_suspend_pending_path(store, vm_name).exists()

    def test_boot_pre_spawn_and_stop_device_handle_stale_and_active_suspend_markers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R27 #1e: pre-spawn `boot_device()` clears stale `suspend_pending` when `Running:
        false`, fails closed without spawning when `Running: true`, and `stop_device()` clears
        stale `suspend_pending` after confirming `Running: false`."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # (a) Stale marker on a suspended VM -> cleared before spawn and boot succeeds.
        paths_a = SimboxPaths(home=tmp_path / "home-r27-5a")
        store_a = (tmp_path / "store-r27-5a").resolve()
        store_a.mkdir()
        vm_a = "vm-r27-stale-boot"
        drv_a = MacTartVmDriver(paths=paths_a, tart_home=store_a, poll_interval=0.005)
        marker_a = drv_a._write_vm_suspend_pending(store_a, vm_a, state="accepted")
        assert marker_a.is_file()

        vm_running_a = False

        def _fake_run_a(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_a,
                                "State": "running" if vm_running_a else "suspended",
                                "Running": vm_running_a,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.55\n")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_a)

        def _spawn_a(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running_a
            assert not marker_a.exists()
            vm_running_a = True
            return _FakePopen(argv)

        monkeypatch.setattr(drv_a, "_spawn_tart_run", _spawn_a)
        res_a = drv_a.boot_device(vm_a, boot_timeout=10.0)
        assert res_a.ok is True
        assert not marker_a.exists()

        # (b) Active suspend save (`Running: true` observed at pre-spawn) -> boot refuses to spawn
        #     duplicate `tart run`, releases SLA reservation, and preserves marker on disk!
        paths_b = SimboxPaths(home=tmp_path / "home-r27-5b")
        store_b = (tmp_path / "store-r27-5b").resolve()
        store_b.mkdir()
        vm_b = "vm-r27-active-boot"
        drv_b = MacTartVmDriver(paths=paths_b, tart_home=store_b, poll_interval=0.005)
        marker_b = drv_b._write_vm_suspend_pending(store_b, vm_b, state="accepted")
        list_calls_b = 0
        spawn_calls_b = 0

        def _fake_run_b(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls_b
            if argv[1] == "list":
                list_calls_b += 1
                # Admission sees stopped; pre-spawn check sees `Running: true` (in-flight save!).
                is_run = list_calls_b >= 2
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_b,
                                "State": "running" if is_run else "stopped",
                                "Running": is_run,
                            }
                        ]
                    ),
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        def _forbid_spawn_b(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal spawn_calls_b
            spawn_calls_b += 1
            raise AssertionError("Must not spawn duplicate tart run while suspend save is active")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_b)
        monkeypatch.setattr(drv_b, "_spawn_tart_run", _forbid_spawn_b)
        res_b = drv_b.boot_device(vm_b, boot_timeout=10.0)
        assert res_b.ok is False
        assert "suspend save is still running" in res_b.detail
        assert spawn_calls_b == 0
        assert marker_b.is_file()
        assert _read_sla_ledger(paths_b)["reservations"] == {}

        # (c) Explicit `stop_device()` clears stale `suspend_pending` after confirming stopped!
        paths_c = SimboxPaths(home=tmp_path / "home-r27-5c")
        store_c = (tmp_path / "store-r27-5c").resolve()
        store_c.mkdir()
        vm_c = "vm-r27-stop-clear"
        drv_c = MacTartVmDriver(paths=paths_c, tart_home=store_c, poll_interval=0.005)
        marker_c = drv_c._write_vm_suspend_pending(store_c, vm_c, state="accepted")
        stopped_c = False

        def _fake_run_c(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal stopped_c
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_c,
                                "State": "stopped" if stopped_c else "running",
                                "Running": not stopped_c,
                            }
                        ]
                    ),
                )
            if argv[1] == "stop":
                stopped_c = True
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_c)
        res_c = drv_c.stop_device(vm_c)
        assert res_c.ok is True
        assert res_c.data["running"] is False
        assert not marker_c.exists()

    def test_stop_device_does_not_clear_suspend_marker_from_replaced_store(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R28 #1: `_clear_stale_suspend_pending_after_not_running` MUST verify the captured
        store identity before AND after re-listing so a replacement store never clears store A's
        pending-suspend marker."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # (a) Store B replaces store A's path right after `_vm_suspend_lock` acquisition
        #     (before re-list) -> marker stays intact and re-list is NOT invoked on store B!
        paths_a = SimboxPaths(home=tmp_path / "home-r28-1a")
        store_a = (tmp_path / "store-r28-1a").resolve()
        store_a.mkdir()
        store_b = (tmp_path / "store-r28-1b-replacement").resolve()
        store_b.mkdir()
        backup_a = tmp_path / "store-r28-1a-backup"
        vm_a = "vm-r28-stop-swap"
        drv_a = MacTartVmDriver(paths=paths_a, tart_home=store_a, poll_interval=0.005)
        fs_a = mac_tart_vm._stat_store_fs_identity(store_a)
        marker_a = drv_a._write_vm_suspend_pending(
            store_a, vm_a, store_fs_id=fs_a, state="accepted"
        )
        assert marker_a.is_file()

        real_suspend_lock_a = drv_a._vm_suspend_lock
        list_calls_a = 0
        swapped_a = False

        @contextlib.contextmanager
        def _swap_on_lock_a(*args: Any, **kwargs: Any) -> Iterator[bool]:
            nonlocal swapped_a
            with real_suspend_lock_a(*args, **kwargs) as waited:
                if not swapped_a:
                    swapped_a = True
                    store_a.rename(backup_a)
                    store_b.rename(store_a)
                yield waited

        monkeypatch.setattr(drv_a, "_vm_suspend_lock", _swap_on_lock_a)

        def _fake_run_a(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls_a
            if argv[1] == "list":
                list_calls_a += 1
                if list_calls_a >= 2:
                    raise AssertionError("Must not re-list replaced store B to clear marker!")
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [{"Source": "local", "Name": vm_a, "State": "stopped", "Running": False}]
                    ),
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_a)
        res_a = drv_a.stop_device(vm_a)
        assert res_a.ok is False
        assert res_a.data["state"] == "unknown"
        assert res_a.data["lifecycle_transition"] == "noop"
        assert "changed filesystem identity" in res_a.detail
        assert marker_a.is_file()
        assert list_calls_a == 1

        # (b) Store B replaces store A's path DURING the re-list call -> post-list verification
        #     catches the swap and leaves store A's marker intact!
        paths_b = SimboxPaths(home=tmp_path / "home-r28-1b")
        store_b1 = (tmp_path / "store-r28-1b1").resolve()
        store_b1.mkdir()
        store_b2 = (tmp_path / "store-r28-1b2").resolve()
        store_b2.mkdir()
        backup_b1 = tmp_path / "store-r28-1b1-backup"
        vm_b = "vm-r28-stop-swap-mid"
        drv_b = MacTartVmDriver(paths=paths_b, tart_home=store_b1, poll_interval=0.005)
        fs_b1 = mac_tart_vm._stat_store_fs_identity(store_b1)
        marker_b = drv_b._write_vm_suspend_pending(
            store_b1, vm_b, store_fs_id=fs_b1, state="accepted"
        )
        list_calls_b = 0

        def _fake_run_b(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls_b
            if argv[1] == "list":
                list_calls_b += 1
                if list_calls_b == 2:
                    store_b1.rename(backup_b1)
                    store_b2.rename(store_b1)
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [{"Source": "local", "Name": vm_b, "State": "stopped", "Running": False}]
                    ),
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_b)
        res_b = drv_b.stop_device(vm_b)
        assert res_b.ok is False
        assert res_b.data["state"] == "unknown"
        assert res_b.data["lifecycle_transition"] == "noop"
        assert "changed filesystem identity" in res_b.detail
        assert list_calls_b == 2
        assert marker_b.is_file()

    def test_suspend_device_rejects_store_swap_at_every_stage_without_suspending_or_clearing_marker(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R28 #2: `suspend_device()` verifies the captured Tart store identity across lock
        acquisition, pre-dispatch, confirmation polling, and post-reconcile re-list so a swapped
        store is never suspended, accepted as `suspended`, or allowed to clear store A's marker."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # (a) Swap right after acquiring `tart-suspend.lock` (before initial `tart list`).
        paths_a = SimboxPaths(home=tmp_path / "home-r28-2a")
        store_a = (tmp_path / "store-r28-2a").resolve()
        store_a.mkdir()
        repl_a = (tmp_path / "repl-r28-2a").resolve()
        repl_a.mkdir()
        drv_a = MacTartVmDriver(paths=paths_a, tart_home=store_a, poll_interval=0.005)
        fs_a = mac_tart_vm._stat_store_fs_identity(store_a)
        marker_a = drv_a._write_vm_suspend_pending(
            store_a, "vm-r28-2a", store_fs_id=fs_a, state="accepted"
        )
        real_lock_a = drv_a._vm_suspend_lock

        @contextlib.contextmanager
        def _swap_in_lock_a(*args: Any, **kwargs: Any) -> Iterator[bool]:
            with real_lock_a(*args, **kwargs) as waited:
                store_a.rename(tmp_path / "bak-r28-2a")
                repl_a.rename(store_a)
                yield waited

        monkeypatch.setattr(drv_a, "_vm_suspend_lock", _swap_in_lock_a)
        monkeypatch.setattr(
            mac_tart_vm,
            "run_bounded",
            lambda argv, **_kw: (_ for _ in ()).throw(AssertionError(f"Should not run {argv}")),
        )
        res_a = drv_a.suspend_device("vm-r28-2a", timeout=5.0)
        assert res_a.ok is False
        assert "changed filesystem identity" in res_a.detail
        assert marker_a.is_file()

        # (b) Swap right after writing fresh `invoking` marker (before `tart suspend`):
        #     MUST clear the fresh `invoking` marker and return ok=False WITHOUT calling suspend!
        paths_b = SimboxPaths(home=tmp_path / "home-r28-2b")
        store_b = (tmp_path / "store-r28-2b").resolve()
        store_b.mkdir()
        repl_b = (tmp_path / "repl-r28-2b").resolve()
        repl_b.mkdir()
        drv_b = MacTartVmDriver(paths=paths_b, tart_home=store_b, poll_interval=0.005)
        fs_b = mac_tart_vm._stat_store_fs_identity(store_b)
        marker_b = drv_b._vm_suspend_pending_path(store_b, "vm-r28-2b", store_fs_id=fs_b)
        real_write_b = drv_b._write_vm_suspend_pending

        def _swap_after_invoking_write(*args: Any, **kwargs: Any) -> Path:
            path = real_write_b(*args, **kwargs)
            store_b.rename(tmp_path / "bak-r28-2b")
            repl_b.rename(store_b)
            return path

        monkeypatch.setattr(drv_b, "_write_vm_suspend_pending", _swap_after_invoking_write)

        def _fake_run_b(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r28-2b",
                                "State": "running",
                                "Running": True,
                            }
                        ]
                    ),
                )
            raise AssertionError(f"Must not invoke {argv} after store swap!")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_b)
        res_b = drv_b.suspend_device("vm-r28-2b", timeout=5.0)
        assert res_b.ok is False
        assert "changed filesystem identity" in res_b.detail
        assert not marker_b.exists()

        # (c) Swap during confirmation polling while store B reports `State: "suspended"`:
        #     MUST return ok=False and leave store A's `accepted` marker intact!
        paths_c = SimboxPaths(home=tmp_path / "home-r28-2c")
        store_c = (tmp_path / "store-r28-2c").resolve()
        store_c.mkdir()
        repl_c = (tmp_path / "repl-r28-2c").resolve()
        repl_c.mkdir()
        drv_c = MacTartVmDriver(paths=paths_c, tart_home=store_c, poll_interval=0.005)
        fs_c = mac_tart_vm._stat_store_fs_identity(store_c)
        marker_c = drv_c._vm_suspend_pending_path(store_c, "vm-r28-2c", store_fs_id=fs_c)
        list_calls_c = 0

        def _fake_run_c(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls_c
            if argv[1] == "list":
                list_calls_c += 1
                if list_calls_c == 1:
                    return _completed(
                        argv,
                        stdout=_tart_list_payload(
                            [
                                {
                                    "Source": "local",
                                    "Name": "vm-r28-2c",
                                    "State": "running",
                                    "Running": True,
                                }
                            ]
                        ),
                    )
                # Store swaps during confirmation poll, returning store B's `suspended` VM!
                store_c.rename(tmp_path / "bak-r28-2c")
                repl_c.rename(store_c)
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r28-2c",
                                "State": "suspended",
                                "Running": False,
                            }
                        ]
                    ),
                )
            if argv[1] == "suspend":
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_c)
        res_c = drv_c.suspend_device("vm-r28-2c", timeout=5.0)
        assert res_c.ok is False
        assert "changed filesystem identity" in res_c.detail
        assert marker_c.is_file()
        assert json.loads(marker_c.read_text(encoding="utf-8"))["state"] == "accepted"

        # (d) Swap after releasing `tart-suspend.lock` during SLA reconciliation before
        #     post-reconcile re-list -> MUST return ok=False without accepting store B!
        paths_d = SimboxPaths(home=tmp_path / "home-r28-2d")
        store_d = (tmp_path / "store-r28-2d").resolve()
        store_d.mkdir()
        repl_d = (tmp_path / "repl-r28-2d").resolve()
        repl_d.mkdir()
        drv_d = MacTartVmDriver(paths=paths_d, tart_home=store_d, poll_interval=0.005)
        list_calls_d = 0

        def _fake_run_d(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls_d
            if argv[1] == "list":
                list_calls_d += 1
                is_run = list_calls_d == 1
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r28-2d",
                                "State": "running" if is_run else "suspended",
                                "Running": is_run,
                            }
                        ]
                    ),
                )
            if argv[1] == "suspend":
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        def _swap_in_reconcile(**_kw: Any) -> None:
            store_d.rename(tmp_path / "bak-r28-2d")
            repl_d.rename(store_d)

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_d)
        monkeypatch.setattr(drv_d, "_reconcile_stale_sla_reservations", _swap_in_reconcile)
        res_d = drv_d.suspend_device("vm-r28-2d", timeout=5.0)
        assert res_d.ok is False
        assert "changed filesystem identity" in res_d.detail
        assert list_calls_d == 2

    @pytest.mark.parametrize("marker_state", ["accepted", "invoking"])
    def test_suspend_device_reuses_in_flight_marker_without_resending_sigusr1(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        marker_state: Literal["accepted", "invoking"],
    ) -> None:
        """CR R28 #3: retrying `suspend_device()` while either an `accepted` OR `invoking` marker
        exists MUST NOT send a second `tart suspend` (SIGUSR1); it polls the existing operation
        directly, preserves the marker on timeout, and succeeds + clears once `suspended`."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        paths = SimboxPaths(home=tmp_path / f"home-r28-3-{marker_state}")
        store = (tmp_path / f"store-r28-3-{marker_state}").resolve()
        store.mkdir()
        vm_name = f"vm-r28-3-{marker_state}"
        drv = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        fs_id = mac_tart_vm._stat_store_fs_identity(store)
        marker = drv._write_vm_suspend_pending(
            store, vm_name, store_fs_id=fs_id, state=marker_state
        )
        assert marker.is_file()

        clock = {"now": 6000.0}
        monkeypatch.setattr(mac_tart_vm.time, "monotonic", lambda: clock["now"])
        monkeypatch.setattr(
            mac_tart_vm.time, "sleep", lambda s: clock.__setitem__("now", clock["now"] + s)
        )

        suspend_cmds: list[list[str]] = []
        vm_running = True
        vm_state = "running"
        polls = 0
        finish_on_poll: int | None = None

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal polls, vm_running, vm_state
            if argv[1] == "list":
                polls += 1
                if finish_on_poll is None:
                    if polls >= 2:
                        clock["now"] += 10.0
                elif polls >= finish_on_poll:
                    vm_running = False
                    vm_state = "suspended"
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_name,
                                "State": vm_state,
                                "Running": vm_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "suspend":
                suspend_cmds.append(list(argv))
                raise AssertionError("Must NOT resend `tart suspend` while marker is active!")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)

        # Retry 1: still running at timeout -> ZERO `tart suspend`, marker preserved!
        tmo = drv.suspend_device(vm_name, timeout=5.0)
        assert tmo.ok is False
        assert tmo.data["timed_out"] is True
        if marker_state == "invoking":
            assert "prior unconfirmed suspend" in tmo.detail
        assert suspend_cmds == []
        assert marker.is_file()
        assert json.loads(marker.read_text(encoding="utf-8"))["state"] == marker_state

        # Retry 2: async save finishes on poll #3 -> ZERO `tart suspend`, succeeds & clears marker!
        polls = 0
        finish_on_poll = 3
        done = drv.suspend_device(vm_name, timeout=5.0)
        assert done.ok is True
        assert done.data["state"] == "suspended"
        assert done.data["running"] is False
        assert suspend_cmds == []
        assert not marker.exists()

        # Corrupt marker JSON -> fails closed with FabricError without invoking `tart suspend`.
        polls = 0
        finish_on_poll = None
        vm_running = True
        vm_state = "running"
        marker.write_text("{corrupt", encoding="utf-8")
        with pytest.raises(FabricError, match="Failed to inspect Tart suspend marker"):
            drv.suspend_device(vm_name, timeout=5.0)
        assert suspend_cmds == []

    def test_boot_device_rechecks_deadline_after_clearing_stale_suspend_marker_without_spawning(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R28 #4: if `boot_timeout` expires during pre-spawn suspend-marker reconciliation,
        `boot_device()` fails cleanly BEFORE spawning `tart run` and releases its reservation."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        paths = SimboxPaths(home=tmp_path / "home-r28-4")
        store = (tmp_path / "store-r28-4").resolve()
        store.mkdir()
        vm_name = "vm-r28-pre-spawn-tmo"
        drv = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        marker = drv._write_vm_suspend_pending(store, vm_name, state="accepted")
        assert marker.is_file()

        clock = {"now": 7000.0}
        monkeypatch.setattr(mac_tart_vm.time, "monotonic", lambda: clock["now"])
        monkeypatch.setattr(
            mac_tart_vm.time, "sleep", lambda s: clock.__setitem__("now", clock["now"] + s)
        )

        list_calls = 0
        spawn_calls = 0

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls
            if argv[1] == "list":
                list_calls += 1
                if list_calls == 2:
                    # Pre-spawn suspend-marker reconciliation consumes remaining boot budget!
                    clock["now"] += 10.0
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_name,
                                "State": "suspended",
                                "Running": False,
                            }
                        ]
                    ),
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        def _forbid_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal spawn_calls
            spawn_calls += 1
            raise AssertionError("Must not spawn tart run after boot deadline expired!")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        monkeypatch.setattr(drv, "_spawn_tart_run", _forbid_spawn)

        res = drv.boot_device(vm_name, boot_timeout=5.0)
        assert res.ok is False
        assert "Timed out after 5s before spawning 'tart run'" in res.detail
        assert spawn_calls == 0
        assert not marker.exists()
        assert _read_sla_ledger(paths)["reservations"] == {}

    def test_boot_device_rechecks_deadline_after_opening_vm_log_closes_fd_without_spawning(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R29 #1: if `boot_timeout` expires during `_open_vm_log_fd()`, `boot_device()` closes
        `log_fd`, fails before spawning `tart run`, and releases its SLA reservation cleanly."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        paths = SimboxPaths(home=tmp_path / "home-r29-1")
        store = (tmp_path / "store-r29-1").resolve()
        store.mkdir()
        vm_name = "vm-r29-log-tmo"
        drv = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)

        clock = {"now": 8000.0}
        monkeypatch.setattr(mac_tart_vm.time, "monotonic", lambda: clock["now"])
        monkeypatch.setattr(
            mac_tart_vm.time, "sleep", lambda s: clock.__setitem__("now", clock["now"] + s)
        )

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_name,
                                "State": "stopped",
                                "Running": False,
                            }
                        ]
                    ),
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        real_open_log = drv._open_vm_log_fd
        opened_fds: list[int] = []
        spawn_calls = 0

        def _slow_open_log(name: str) -> tuple[int, Path]:
            fd, path = real_open_log(name)
            opened_fds.append(fd)
            clock["now"] += 10.0  # Opening VM log crosses the 5.0s boot deadline!
            return fd, path

        def _forbid_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal spawn_calls
            spawn_calls += 1
            raise AssertionError("Must not spawn tart run after _open_vm_log_fd crossed deadline!")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        monkeypatch.setattr(drv, "_open_vm_log_fd", _slow_open_log)
        monkeypatch.setattr(drv, "_spawn_tart_run", _forbid_spawn)

        res = drv.boot_device(vm_name, boot_timeout=5.0)
        assert res.ok is False
        assert "Timed out after 5s before spawning 'tart run'" in res.detail
        assert spawn_calls == 0
        assert len(opened_fds) == 1
        with pytest.raises(OSError, match=f"Errno {errno.EBADF}") as fd_exc:
            os.fstat(opened_fds[0])
        assert fd_exc.value.errno == errno.EBADF
        assert _read_sla_ledger(paths)["reservations"] == {}

    def test_suspend_device_requires_verified_store_identity_and_rejects_materialized_store(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R29 #2: initial `EIO` on `lstat(store)` aborts `suspend_device()` with FabricError
        BEFORE acquiring `tart-suspend.lock`, explicit `store_fs_id=None` never re-stats a later
        materialized Store B, and `stop_device()` skips clearing markers on store inspection EIO."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # (a) Initial `lstat` EIO aborts with FabricError BEFORE acquiring `tart-suspend.lock`.
        paths_a = SimboxPaths(home=tmp_path / "home-r29-2a")
        store_a = (tmp_path / "store-r29-2a").resolve()
        store_a.mkdir()
        drv_a = MacTartVmDriver(paths=paths_a, tart_home=store_a, poll_interval=0.005)
        real_lstat = mac_tart_vm.os.lstat
        lock_entered_a = False

        @contextlib.contextmanager
        def _forbid_lock_a(*_a: Any, **_kw: Any) -> Iterator[bool]:
            nonlocal lock_entered_a
            lock_entered_a = True
            raise AssertionError("Must not acquire tart-suspend.lock when store lstat fails!")
            yield False

        def _eio_lstat_a(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
            if Path(path) == store_a:
                raise OSError(errno.EIO, "simulated store lstat EIO")
            return real_lstat(path, *args, **kwargs)

        monkeypatch.setattr(drv_a, "_vm_suspend_lock", _forbid_lock_a)
        monkeypatch.setattr(mac_tart_vm.os, "lstat", _eio_lstat_a)
        monkeypatch.setattr(
            mac_tart_vm,
            "run_bounded",
            lambda argv, **_kw: (_ for _ in ()).throw(AssertionError(f"Should not run {argv}")),
        )
        with pytest.raises(FabricError, match="Invalid Tart store TART_HOME"):
            drv_a.suspend_device("vm-r29-eio", timeout=5.0)
        assert lock_entered_a is False
        monkeypatch.setattr(mac_tart_vm.os, "lstat", real_lstat)

        # (b) Absent store (`pinned_fs_id=None`) followed by Store B materializing at the same
        #     path: explicit `store_fs_id=None` keeps `path:` key (never switching to Store B's
        #     inode!) AND `_verify_admitted_store_available` rejects the materialized Store B!
        paths_b = SimboxPaths(home=tmp_path / "home-r29-2b")
        store_b = tmp_path / "store-r29-2b-missing"
        drv_b = MacTartVmDriver(paths=paths_b, tart_home=store_b, poll_interval=0.005)
        stem_before = drv_b._vm_lock_stem(store_b, "vm-r29-mat", store_fs_id=None)
        real_lock_b = drv_b._vm_suspend_lock

        @contextlib.contextmanager
        def _materialize_store_b(*args: Any, **kwargs: Any) -> Iterator[bool]:
            with real_lock_b(*args, **kwargs) as waited:
                store_b.mkdir(exist_ok=True)
                yield waited

        monkeypatch.setattr(drv_b, "_vm_suspend_lock", _materialize_store_b)
        monkeypatch.setattr(
            mac_tart_vm,
            "run_bounded",
            lambda argv, **_kw: (_ for _ in ()).throw(AssertionError(f"Should not run {argv}")),
        )
        res_b = drv_b.suspend_device("vm-r29-mat", timeout=5.0)
        assert res_b.ok is False
        assert "materialized after capture" in res_b.detail
        # Explicit `store_fs_id=None` MUST remain path-keyed even after `store_b` exists on disk,
        # distinct from the newly materialized inode key!
        assert drv_b._vm_lock_stem(store_b, "vm-r29-mat", store_fs_id=None) == stem_before
        assert drv_b._vm_lock_stem(store_b, "vm-r29-mat") != stem_before

        # (c) `stop_device()` fails closed with FabricError BEFORE invoking ANY subprocess when
        #     initial `lstat(store)` raises EIO, leaving Store A's suspend marker intact!
        paths_c = SimboxPaths(home=tmp_path / "home-r29-2c")
        store_c = (tmp_path / "store-r29-2c").resolve()
        store_c.mkdir()
        drv_c = MacTartVmDriver(paths=paths_c, tart_home=store_c, poll_interval=0.005)
        fs_c = mac_tart_vm._stat_store_fs_identity(store_c)
        marker_c = drv_c._write_vm_suspend_pending(
            store_c, "vm-r29-stop-eio", store_fs_id=fs_c, state="accepted"
        )
        real_lstat_c = mac_tart_vm.os.lstat

        def _eio_lstat_c(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
            if Path(path) == store_c:
                raise OSError(errno.EIO, "simulated stop store EIO")
            return real_lstat_c(path, *args, **kwargs)

        monkeypatch.setattr(mac_tart_vm.os, "lstat", _eio_lstat_c)
        monkeypatch.setattr(
            mac_tart_vm,
            "run_bounded",
            lambda argv, **_kw: (_ for _ in ()).throw(
                AssertionError(f"stop_device must not invoke subprocess on store EIO: {argv}")
            ),
        )
        with pytest.raises(FabricError, match="Invalid Tart store TART_HOME"):
            drv_c.stop_device("vm-r29-stop-eio")
        assert marker_c.is_file()
        monkeypatch.setattr(mac_tart_vm.os, "lstat", real_lstat_c)

        # Control: stable store `already_stopped` uses ONLY `tart list` and succeeds cleanly.
        def _list_only_stopped(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r29-stop-eio",
                                "State": "stopped",
                                "Running": False,
                            }
                        ]
                    ),
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _list_only_stopped)
        res_c = drv_c.stop_device("vm-r29-stop-eio")
        assert res_c.ok is True
        assert res_c.data["lifecycle_transition"] == "already_stopped"
        assert not marker_c.exists()

    def test_suspend_device_launch_error_clears_invoking_and_resend_unconfirmed_recovers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R29 #3: confirmed pre-launch errors (`FileNotFoundError`/`PermissionError(EACCES)`)
        clear the fresh `invoking` marker so retry succeeds; post-launch timeout/pipe `EIO` retains
        `invoking`, default retry reports recovery metadata without resending, explicit
        `allow_resend_unconfirmed=True` recovers `invoking`, and `accepted` NEVER resends."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # (a) Confirmed pre-launch failures (`FileNotFoundError` & `PermissionError(EACCES)`)
        #     clear `invoking` so restoring Tart immediately unblocks a normal retry!
        for label, launch_exc in (
            ("enoent", FileNotFoundError(errno.ENOENT, "No such file or directory", "tart")),
            ("eacces", PermissionError(errno.EACCES, "Permission denied", "tart")),
        ):
            paths_a = SimboxPaths(home=tmp_path / f"home-r29-3a-{label}")
            store_a = (tmp_path / f"store-r29-3a-{label}").resolve()
            store_a.mkdir()
            vm_a = f"vm-r29-launch-{label}"
            drv_a = MacTartVmDriver(paths=paths_a, tart_home=store_a, poll_interval=0.005)
            marker_a = drv_a._vm_suspend_pending_path(store_a, vm_a)
            fail_launch = True
            suspended_a = False
            suspend_calls_a = 0

            def _make_run_a(
                target_vm: str,
                exc_to_raise: BaseException,
                state_box: dict[str, Any],
            ) -> Callable[..., subprocess.CompletedProcess[str]]:
                def _run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
                    if argv[1] == "list":
                        is_susp = state_box["suspended"]
                        return _completed(
                            argv,
                            stdout=_tart_list_payload(
                                [
                                    {
                                        "Source": "local",
                                        "Name": target_vm,
                                        "State": "suspended" if is_susp else "running",
                                        "Running": not is_susp,
                                    }
                                ]
                            ),
                        )
                    if argv[1] == "suspend":
                        state_box["suspend_calls"] += 1
                        if state_box["fail_launch"]:
                            raise exc_to_raise
                        state_box["suspended"] = True
                        return _completed(argv, returncode=0)
                    raise AssertionError(f"Unexpected cmd: {argv}")

                return _run

            box_a: dict[str, Any] = {
                "fail_launch": fail_launch,
                "suspended": suspended_a,
                "suspend_calls": suspend_calls_a,
            }
            monkeypatch.setattr(mac_tart_vm, "run_bounded", _make_run_a(vm_a, launch_exc, box_a))
            with pytest.raises(FabricError, match="Failed to execute"):
                drv_a.suspend_device(vm_a, timeout=5.0)
            assert not marker_a.exists()

            box_a["fail_launch"] = False
            ok_a = drv_a.suspend_device(vm_a, timeout=5.0)
            assert ok_a.ok is True
            assert ok_a.data["state"] == "suspended"
            assert box_a["suspend_calls"] == 2
            assert not marker_a.exists()

        # (b) Post-launch timeout, pipe `EIO`, and `KeyboardInterrupt` hide whether Tart exited 0
        #     -> preserve fail-closed `dispatch` so neither default retry NOR
        #     `allow_resend_unconfirmed=True` resends! Observed negative returncodes (signal
        #     termination) downgrade `dispatch` -> `invoking`, where default retry refuses resend
        #     and exposes recovery guidance, explicit `allow_resend_unconfirmed=True` resends and
        #     succeeds, and `accepted` NEVER resends!
        for label, post_exc in (
            ("timeout", subprocess.TimeoutExpired(["tart", "suspend", "vm"], 1.0)),
            ("pipe-eio", OSError(errno.EIO, "pipe I/O error")),
            ("kbd-int", KeyboardInterrupt("interrupted during tart suspend")),
        ):
            paths_b = SimboxPaths(home=tmp_path / f"home-r29-3b-{label}")
            store_b = (tmp_path / f"store-r29-3b-{label}").resolve()
            store_b.mkdir()
            vm_b = f"vm-r29-post-{label}"
            drv_b = MacTartVmDriver(paths=paths_b, tart_home=store_b, poll_interval=0.005)
            marker_b = drv_b._vm_suspend_pending_path(store_b, vm_b)

            clock_b = {"now": 9000.0}
            monkeypatch.setattr(mac_tart_vm.time, "monotonic", lambda c=clock_b: c["now"])
            monkeypatch.setattr(
                mac_tart_vm.time,
                "sleep",
                lambda s, c=clock_b: c.__setitem__("now", c["now"] + s),
            )

            box_b: dict[str, Any] = {
                "mode": "post_err",
                "suspend_calls": 0,
                "list_calls": 0,
                "suspended": False,
            }

            def _make_run_b(
                target_vm: str,
                exc_to_raise: BaseException,
                state_box: dict[str, Any],
                clk: dict[str, float],
            ) -> Callable[..., subprocess.CompletedProcess[str]]:
                def _run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
                    if argv[1] == "list":
                        state_box["list_calls"] += 1
                        if state_box["mode"] == "tmo_poll" and state_box["list_calls"] >= 2:
                            clk["now"] += 10.0
                        is_susp = state_box["suspended"]
                        return _completed(
                            argv,
                            stdout=_tart_list_payload(
                                [
                                    {
                                        "Source": "local",
                                        "Name": target_vm,
                                        "State": "suspended" if is_susp else "running",
                                        "Running": not is_susp,
                                    }
                                ]
                            ),
                        )
                    if argv[1] == "suspend":
                        state_box["suspend_calls"] += 1
                        if state_box["mode"] == "post_err":
                            raise exc_to_raise
                        if state_box["mode"] == "sigterm":
                            return _completed(argv, returncode=-signal.SIGTERM, stderr="killed")
                        if state_box["mode"] == "forbid_resend":
                            raise AssertionError("Must NEVER resend on accepted/dispatch marker!")
                        state_box["suspended"] = True
                        return _completed(argv, returncode=0)
                    raise AssertionError(f"Unexpected cmd: {argv}")

                return _run

            monkeypatch.setattr(
                mac_tart_vm, "run_bounded", _make_run_b(vm_b, post_exc, box_b, clock_b)
            )

            # Initial call hits post-launch exception -> preserves fail-closed `dispatch` marker!
            expected_exc: type[BaseException] = (
                KeyboardInterrupt if isinstance(post_exc, KeyboardInterrupt) else FabricError
            )
            with pytest.raises(expected_exc):
                drv_b.suspend_device(vm_b, timeout=5.0)
            assert marker_b.is_file()
            assert json.loads(marker_b.read_text(encoding="utf-8"))["state"] == "dispatch"
            assert box_b["suspend_calls"] == 1

            # Neither default retry NOR `allow_resend_unconfirmed=True` resends on `dispatch`!
            box_b["mode"] = "tmo_poll"
            box_b["list_calls"] = 0
            tmo_disp = drv_b.suspend_device(vm_b, timeout=5.0, allow_resend_unconfirmed=True)
            assert tmo_disp.ok is False
            assert tmo_disp.data["timed_out"] is True
            assert tmo_disp.data["marker_state"] == "dispatch"
            assert tmo_disp.data["suspend_marker_path"] == str(marker_b)
            assert "allow_resend_unconfirmed" not in tmo_disp.detail
            assert "stop_device()" in tmo_disp.detail
            assert box_b["suspend_calls"] == 1
            assert marker_b.is_file()

            # Observed signal termination (`returncode=-SIGTERM`) downgrades `dispatch` ->
            # `invoking`: default retry exposes recovery without resending, and explicit
            # `allow_resend_unconfirmed=True` recovers `invoking` and succeeds!
            marker_b.unlink()
            box_b["mode"] = "sigterm"
            box_b["list_calls"] = 0
            sig_b = drv_b.suspend_device(vm_b, timeout=5.0)
            assert sig_b.ok is False
            assert sig_b.data["marker_state"] == "invoking"
            assert json.loads(marker_b.read_text(encoding="utf-8"))["state"] == "invoking"
            assert box_b["suspend_calls"] == 2

            box_b["mode"] = "tmo_poll"
            box_b["list_calls"] = 0
            tmo_b = drv_b.suspend_device(vm_b, timeout=5.0)
            assert tmo_b.ok is False
            assert tmo_b.data["timed_out"] is True
            assert tmo_b.data["marker_state"] == "invoking"
            assert tmo_b.data["suspend_marker_path"] == str(marker_b)
            assert "allow_resend_unconfirmed=True" in tmo_b.detail
            assert "stop_device()" in tmo_b.detail
            assert box_b["suspend_calls"] == 2
            assert marker_b.is_file()

            # Operator-authorized `allow_resend_unconfirmed=True` recovers `invoking` and succeeds!
            box_b["mode"] = "succeed"
            box_b["list_calls"] = 0
            ok_b = drv_b.suspend_device(vm_b, timeout=5.0, allow_resend_unconfirmed=True)
            assert ok_b.ok is True
            assert ok_b.data["state"] == "suspended"
            assert box_b["suspend_calls"] == 3
            assert not marker_b.exists()

            # Safety boundary: `allow_resend_unconfirmed=True` MUST NEVER resend on `accepted`!
            drv_b._write_vm_suspend_pending(store_b, vm_b, state="accepted")
            box_b["mode"] = "forbid_resend"
            box_b["list_calls"] = 0
            box_b["suspended"] = False

            def _finish_accepted_poll(
                argv: list[str],
                *,
                target_vm: str = vm_b,
                state_box: dict[str, Any] = box_b,
                **_kw: Any,
            ) -> subprocess.CompletedProcess[str]:
                if argv[1] == "list":
                    state_box["list_calls"] += 1
                    is_susp = state_box["list_calls"] >= 2
                    return _completed(
                        argv,
                        stdout=_tart_list_payload(
                            [
                                {
                                    "Source": "local",
                                    "Name": target_vm,
                                    "State": "suspended" if is_susp else "running",
                                    "Running": not is_susp,
                                }
                            ]
                        ),
                    )
                raise AssertionError(f"Must NEVER invoke {argv} on accepted marker!")

            monkeypatch.setattr(mac_tart_vm, "run_bounded", _finish_accepted_poll)
            acc_ok = drv_b.suspend_device(vm_b, timeout=5.0, allow_resend_unconfirmed=True)
            assert acc_ok.ok is True
            assert acc_ok.data["state"] == "suspended"
            assert not marker_b.exists()

            with pytest.raises(FabricError, match="allow_resend_unconfirmed must be a bool"):
                drv_b.suspend_device(vm_b, allow_resend_unconfirmed="yes")  # type: ignore[arg-type]

    def test_suspend_device_signal_terminated_cli_preserves_invoking_while_positive_exit_clears(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R29 #4: negative returncode (`-15`/`-9`) preserves `invoking` marker so default retry
        polls the active save without a second SIGUSR1, whereas positive returncode (`1`) clears
        the fresh `invoking` marker so retry dispatches cleanly."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # (a) Signal-terminated `tart suspend` (-15 and -9) preserves `invoking`; retry polls
        #     without resending `tart suspend` and succeeds once the async save completes!
        for sig_rc in (-15, -9):
            paths_a = SimboxPaths(home=tmp_path / f"home-r29-4a-{abs(sig_rc)}")
            store_a = (tmp_path / f"store-r29-4a-{abs(sig_rc)}").resolve()
            store_a.mkdir()
            vm_a = f"vm-r29-sig-{abs(sig_rc)}"
            drv_a = MacTartVmDriver(paths=paths_a, tart_home=store_a, poll_interval=0.005)
            marker_a = drv_a._vm_suspend_pending_path(store_a, vm_a)
            box_a: dict[str, Any] = {"suspend_calls": 0, "retry_phase": False, "retry_lists": 0}

            def _make_run_sig(
                target_vm: str,
                rc: int,
                state_box: dict[str, Any],
            ) -> Callable[..., subprocess.CompletedProcess[str]]:
                def _run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
                    if argv[1] == "list":
                        is_susp = False
                        if state_box["retry_phase"]:
                            state_box["retry_lists"] += 1
                            is_susp = state_box["retry_lists"] >= 2
                        return _completed(
                            argv,
                            stdout=_tart_list_payload(
                                [
                                    {
                                        "Source": "local",
                                        "Name": target_vm,
                                        "State": "suspended" if is_susp else "running",
                                        "Running": not is_susp,
                                    }
                                ]
                            ),
                        )
                    if argv[1] == "suspend":
                        state_box["suspend_calls"] += 1
                        if state_box["retry_phase"]:
                            raise AssertionError("Default retry must NOT resend after signal kill!")
                        return _completed(argv, returncode=rc, stderr="killed")
                    raise AssertionError(f"Unexpected cmd: {argv}")

                return _run

            monkeypatch.setattr(mac_tart_vm, "run_bounded", _make_run_sig(vm_a, sig_rc, box_a))
            sig_res = drv_a.suspend_device(vm_a, timeout=5.0)
            assert sig_res.ok is False
            assert sig_res.data["returncode"] == sig_rc
            assert sig_res.data["signal_terminated"] is True
            assert sig_res.data["marker_state"] == "invoking"
            assert sig_res.data["suspend_marker_path"] == str(marker_a)
            assert marker_a.is_file()
            assert json.loads(marker_a.read_text(encoding="utf-8"))["state"] == "invoking"

            # Default retry polls active save WITHOUT calling `tart suspend` again and succeeds!
            box_a["retry_phase"] = True
            retry_ok = drv_a.suspend_device(vm_a, timeout=5.0)
            assert retry_ok.ok is True
            assert retry_ok.data["state"] == "suspended"
            assert box_a["suspend_calls"] == 1
            assert not marker_a.exists()

        # (b) Normal positive non-zero exit (`rc=1`) clears fresh `invoking` so retry dispatches!
        paths_b = SimboxPaths(home=tmp_path / "home-r29-4b")
        store_b = (tmp_path / "store-r29-4b").resolve()
        store_b.mkdir()
        vm_b = "vm-r29-pos-exit"
        drv_b = MacTartVmDriver(paths=paths_b, tart_home=store_b, poll_interval=0.005)
        marker_b = drv_b._vm_suspend_pending_path(store_b, vm_b)
        suspend_calls_b = 0
        suspended_b = False

        def _fake_run_b(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal suspend_calls_b, suspended_b
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_b,
                                "State": "suspended" if suspended_b else "running",
                                "Running": not suspended_b,
                            }
                        ]
                    ),
                )
            if argv[1] == "suspend":
                suspend_calls_b += 1
                if suspend_calls_b == 1:
                    return _completed(argv, returncode=1, stderr="transient CLI error")
                suspended_b = True
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_b)
        fail_b = drv_b.suspend_device(vm_b, timeout=5.0)
        assert fail_b.ok is False
        assert fail_b.data["returncode"] == 1
        assert "signal_terminated" not in fail_b.data
        assert not marker_b.exists()

        ok_b = drv_b.suspend_device(vm_b, timeout=5.0)
        assert ok_b.ok is True
        assert ok_b.data["state"] == "suspended"
        assert suspend_calls_b == 2
        assert not marker_b.exists()

    def test_suspend_device_real_run_bounded_distinguishes_emfile_from_post_launch_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R30 #1: real `run_bounded` `stage_out` distinguishes pre-launch `Popen` `EMFILE`
        (clears fresh `invoking` marker so retry succeeds) from post-launch `ValueError`/`EIO`
        after `Popen` succeeds (preserves `invoking` marker as plain `FabricError`)."""
        from simbox.core import subproc as core_subproc

        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        real_run_bounded = core_subproc.run_bounded

        # (a) Pre-launch `Popen` EMFILE -> `stage_out == ["pre_launch"]` -> clears fresh `invoking`.
        paths_a = SimboxPaths(home=tmp_path / "home-r30-1a")
        store_a = (tmp_path / "store-r30-1a").resolve()
        store_a.mkdir()
        vm_a = "vm-r30-emfile"
        drv_a = MacTartVmDriver(paths=paths_a, tart_home=store_a, poll_interval=0.005)
        marker_a = drv_a._vm_suspend_pending_path(store_a, vm_a)
        suspended_a = False
        emfile_active = True
        suspend_calls_a = 0

        real_popen = core_subproc.subprocess.Popen

        def _emfile_popen(*_args: Any, **_kwargs: Any) -> Any:
            raise OSError(errno.EMFILE, "Too many open files")

        def _dispatch_a(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal suspend_calls_a, suspended_a
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_a,
                                "State": "suspended" if suspended_a else "running",
                                "Running": not suspended_a,
                            }
                        ]
                    ),
                )
            if argv[1] == "suspend":
                suspend_calls_a += 1
                if emfile_active:
                    return real_run_bounded(argv, **kw)
                suspended_a = True
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _dispatch_a)
        monkeypatch.setattr(core_subproc.subprocess, "Popen", _emfile_popen)
        with pytest.raises(mac_tart_vm._TartCommandLaunchError, match="Too many open files"):
            drv_a.suspend_device(vm_a, timeout=5.0)
        assert not marker_a.exists()

        monkeypatch.setattr(core_subproc.subprocess, "Popen", real_popen)
        emfile_active = False
        ok_a = drv_a.suspend_device(vm_a, timeout=5.0)
        assert ok_a.ok is True
        assert ok_a.data["state"] == "suspended"
        assert suspend_calls_a == 2
        assert not marker_a.exists()

        # (b) Post-launch `ValueError`, `OSError(EIO)`, and `PermissionError(EACCES)` after real
        #     `Popen` succeeds -> `stage_out == ["launched"]` -> raises plain `FabricError`
        #     wrapping that exact exception (distinguishing stage tracking from errno fallback)
        #     and PRESERVES `invoking` marker on disk!
        for label, post_exc in (
            ("val", ValueError("post-launch bad fd")),
            ("eio", OSError(errno.EIO, "post-launch pipe EIO")),
            ("eacces", PermissionError(errno.EACCES, "post-launch EACCES")),
        ):
            paths_b = SimboxPaths(home=tmp_path / f"home-r30-1b-{label}")
            store_b = (tmp_path / f"store-r30-1b-{label}").resolve()
            store_b.mkdir()
            vm_b = f"vm-r30-post-{label}"
            drv_b = MacTartVmDriver(paths=paths_b, tart_home=store_b, poll_interval=0.005)
            marker_b = drv_b._vm_suspend_pending_path(store_b, vm_b)

            def _make_dispatch_b(target_vm: str) -> Callable[..., subprocess.CompletedProcess[str]]:
                def _dispatch(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
                    if argv[1] == "list":
                        return _completed(
                            argv,
                            stdout=_tart_list_payload(
                                [
                                    {
                                        "Source": "local",
                                        "Name": target_vm,
                                        "State": "running",
                                        "Running": True,
                                    }
                                ]
                            ),
                        )
                    if argv[1] == "suspend":
                        # Launch a real trivial process so `subprocess.Popen` succeeds before
                        # `os.set_blocking` raises our post-launch error!
                        return real_run_bounded([sys.executable, "-c", "pass"], **kw)
                    raise AssertionError(f"Unexpected cmd: {argv}")

                return _dispatch

            monkeypatch.setattr(mac_tart_vm, "run_bounded", _make_dispatch_b(vm_b))
            monkeypatch.setattr(
                core_subproc.os,
                "set_blocking",
                lambda _fd, _flag, exc=post_exc: (_ for _ in ()).throw(exc),
            )
            with pytest.raises(FabricError) as exc_info:
                drv_b.suspend_device(vm_b, timeout=5.0)
            assert not isinstance(exc_info.value, mac_tart_vm._TartCommandLaunchError)
            assert exc_info.value.__cause__ is post_exc
            assert marker_b.is_file()
            assert json.loads(marker_b.read_text(encoding="utf-8"))["state"] == "dispatch"

    def test_boot_device_rechecks_admitted_store_after_opening_vm_log_closes_fd_without_spawning(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R30 #2: if Store B replaces Store A during `_open_vm_log_fd()`, `boot_device()`
        closes `log_fd`, aborts before spawning `tart run`, and releases Store A's reservation."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        paths = SimboxPaths(home=tmp_path / "home-r30-2")
        store_a = (tmp_path / "store-r30-2a").resolve()
        store_a.mkdir()
        store_b = (tmp_path / "store-r30-2b").resolve()
        store_b.mkdir()
        vm_name = "vm-r30-log-swap"
        drv = MacTartVmDriver(paths=paths, tart_home=store_a, poll_interval=0.005)

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_name,
                                "State": "stopped",
                                "Running": False,
                            }
                        ]
                    ),
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        real_open_log = drv._open_vm_log_fd
        opened_fds: list[int] = []
        spawn_calls = 0

        def _swap_during_open_log(name: str) -> tuple[int, Path]:
            fd, path = real_open_log(name)
            opened_fds.append(fd)
            store_a.rename(tmp_path / "bak-r30-2a")
            store_b.rename(store_a)
            return fd, path

        def _forbid_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal spawn_calls
            spawn_calls += 1
            raise AssertionError("Must not spawn tart run after Store B replaced Store A!")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        monkeypatch.setattr(drv, "_open_vm_log_fd", _swap_during_open_log)
        monkeypatch.setattr(drv, "_spawn_tart_run", _forbid_spawn)

        res = drv.boot_device(vm_name, boot_timeout=5.0)
        assert res.ok is False
        assert "changed filesystem identity" in res.detail
        assert spawn_calls == 0
        assert len(opened_fds) == 1
        with pytest.raises(OSError, match=f"Errno {errno.EBADF}") as fd_exc:
            os.fstat(opened_fds[0])
        assert fd_exc.value.errno == errno.EBADF
        assert _read_sla_ledger(paths)["reservations"] == {}

    def test_suspend_device_invoking_poll_clears_marker_when_vm_stops_without_misleading_advice(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R30 #3: when polling an existing `invoking` marker observes the VM transition to
        `stopped` (`Running: false`) and clears the marker, the timeout result omits
        `marker_state`/`suspend_marker_path` and does NOT advise resending or `stop_device()`."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        paths = SimboxPaths(home=tmp_path / "home-r30-3")
        store = (tmp_path / "store-r30-3").resolve()
        store.mkdir()
        vm_name = "vm-r30-inv-stop"
        drv = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        marker = drv._write_vm_suspend_pending(store, vm_name, state="invoking")
        assert marker.is_file()

        clock = {"now": 10000.0}
        monkeypatch.setattr(mac_tart_vm.time, "monotonic", lambda: clock["now"])
        monkeypatch.setattr(
            mac_tart_vm.time, "sleep", lambda s: clock.__setitem__("now", clock["now"] + s)
        )

        list_calls = 0

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls
            if argv[1] == "list":
                list_calls += 1
                if list_calls == 1:
                    # Initial inventory sees VM still running -> enters `invoking` poll path.
                    return _completed(
                        argv,
                        stdout=_tart_list_payload(
                            [
                                {
                                    "Source": "local",
                                    "Name": vm_name,
                                    "State": "running",
                                    "Running": True,
                                }
                            ]
                        ),
                    )
                # Poll observes VM stopped without suspending, then deadline elapses.
                clock["now"] += 10.0
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_name,
                                "State": "stopped",
                                "Running": False,
                            }
                        ]
                    ),
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        res = drv.suspend_device(vm_name, timeout=5.0)
        assert res.ok is False
        assert res.data["timed_out"] is True
        assert res.data["state"] == "stopped"
        assert res.data["running"] is False
        assert not marker.exists()
        assert "marker_state" not in res.data
        assert "suspend_marker_path" not in res.data
        assert "allow_resend_unconfirmed" not in res.detail
        assert "stop_device()" not in res.detail

    def test_stop_device_rejects_store_swap_before_dispatch_and_during_confirmation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R30 #4: `stop_device()` verifies the captured store before dispatching `tart stop`
        AND before/after confirmation polling so a replacement store is never stopped, accepted
        as stopped, or allowed to clear Store A's suspend marker."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # (a) Store B replaces Store A during initial `tart list` (before `tart stop`) ->
        #     refuses WITHOUT calling `tart stop` and leaves Store A's suspend marker intact!
        paths_a = SimboxPaths(home=tmp_path / "home-r30-4a")
        store_a = (tmp_path / "store-r30-4a").resolve()
        store_a.mkdir()
        repl_a = (tmp_path / "repl-r30-4a").resolve()
        repl_a.mkdir()
        drv_a = MacTartVmDriver(paths=paths_a, tart_home=store_a, poll_interval=0.005)
        fs_a = mac_tart_vm._stat_store_fs_identity(store_a)
        marker_a = drv_a._write_vm_suspend_pending(
            store_a, "vm-r30-4a", store_fs_id=fs_a, state="accepted"
        )

        def _fake_run_a(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                store_a.rename(tmp_path / "bak-r30-4a")
                repl_a.rename(store_a)
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r30-4a",
                                "State": "running",
                                "Running": True,
                            }
                        ]
                    ),
                )
            raise AssertionError(f"stop_device must NOT dispatch {argv} after store swap!")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_a)
        res_a = drv_a.stop_device("vm-r30-4a")
        assert res_a.ok is False
        assert res_a.data["lifecycle_transition"] == "noop"
        assert "changed filesystem identity" in res_a.detail
        assert marker_a.is_file()

        # (b) Store B replaces Store A after `tart stop` (before post-stop confirmation) while
        #     Store B reports `State: "stopped", Running: false` -> returns ok=False, state=unknown,
        #     WITHOUT confirming against Store B or clearing Store A's marker!
        paths_b = SimboxPaths(home=tmp_path / "home-r30-4b")
        store_b = (tmp_path / "store-r30-4b").resolve()
        store_b.mkdir()
        repl_b = (tmp_path / "repl-r30-4b").resolve()
        repl_b.mkdir()
        drv_b = MacTartVmDriver(paths=paths_b, tart_home=store_b, poll_interval=0.005)
        fs_b = mac_tart_vm._stat_store_fs_identity(store_b)
        marker_b = drv_b._write_vm_suspend_pending(
            store_b, "vm-r30-4b", store_fs_id=fs_b, state="accepted"
        )
        list_calls_b = 0

        def _fake_run_b(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls_b
            if argv[1] == "list":
                list_calls_b += 1
                if list_calls_b == 1:
                    return _completed(
                        argv,
                        stdout=_tart_list_payload(
                            [
                                {
                                    "Source": "local",
                                    "Name": "vm-r30-4b",
                                    "State": "running",
                                    "Running": True,
                                }
                            ]
                        ),
                    )
                raise AssertionError("Must not confirm stop against replaced Store B!")
            if argv[1] == "stop":
                store_b.rename(tmp_path / "bak-r30-4b")
                repl_b.rename(store_b)
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_b)
        res_b = drv_b.stop_device("vm-r30-4b")
        assert res_b.ok is False
        assert res_b.data["state"] == "unknown"
        assert res_b.data["lifecycle_transition"] == "unknown"
        assert "changed filesystem identity" in res_b.detail
        assert list_calls_b == 1
        assert marker_b.is_file()

        # (c) Store B replaces Store A DURING post-stop confirmation `tart list` (returning
        #     Store B's `State: "stopped", Running: false`) -> post-list verification catches the
        #     swap, returns ok=False, state=unknown, and leaves Store A's marker intact!
        paths_c = SimboxPaths(home=tmp_path / "home-r30-4c")
        store_c = (tmp_path / "store-r30-4c").resolve()
        store_c.mkdir()
        repl_c = (tmp_path / "repl-r30-4c").resolve()
        repl_c.mkdir()
        drv_c = MacTartVmDriver(paths=paths_c, tart_home=store_c, poll_interval=0.005)
        fs_c = mac_tart_vm._stat_store_fs_identity(store_c)
        marker_c = drv_c._write_vm_suspend_pending(
            store_c, "vm-r30-4c", store_fs_id=fs_c, state="accepted"
        )
        list_calls_c = 0

        def _fake_run_c(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls_c
            if argv[1] == "list":
                list_calls_c += 1
                if list_calls_c == 1:
                    return _completed(
                        argv,
                        stdout=_tart_list_payload(
                            [
                                {
                                    "Source": "local",
                                    "Name": "vm-r30-4c",
                                    "State": "running",
                                    "Running": True,
                                }
                            ]
                        ),
                    )
                store_c.rename(tmp_path / "bak-r30-4c")
                repl_c.rename(store_c)
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-r30-4c",
                                "State": "stopped",
                                "Running": False,
                            }
                        ]
                    ),
                )
            if argv[1] == "stop":
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_c)
        res_c = drv_c.stop_device("vm-r30-4c")
        assert res_c.ok is False
        assert res_c.data["state"] == "unknown"
        assert res_c.data["lifecycle_transition"] == "unknown"
        assert "changed filesystem identity" in res_c.detail
        assert list_calls_c == 2
        assert marker_c.is_file()

    def test_round31_popen_spawning_eio_preserves_marker_and_selector_eio_clears(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R31 #1: an ambiguous `OSError(EIO)` raised inside `Popen` (e.g., parent reading
        `errpipe` after `_fork_exec` started Tart) preserves `invoking` so default retries poll
        without resending; a failure BEFORE `Popen` (`DefaultSelector` raising `EIO`) clears it."""
        import errno

        from simbox.core import subproc as core_subproc

        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        real_run_bounded = core_subproc.run_bounded

        # (a) `Popen` raises `OSError(EIO)` during `spawning` -> preserves `invoking` marker
        #     and subsequent default retry polls WITHOUT calling `tart suspend` again!
        paths_a = SimboxPaths(home=tmp_path / "home-r31-1a")
        store_a = (tmp_path / "store-r31-1a").resolve()
        store_a.mkdir()
        vm_a = "vm-r31-popen-eio"
        drv_a = MacTartVmDriver(paths=paths_a, tart_home=store_a, poll_interval=0.005)
        marker_a = drv_a._vm_suspend_pending_path(store_a, vm_a)
        suspend_calls_a = 0
        list_calls_a = 0

        def _dispatch_a(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal suspend_calls_a, list_calls_a
            if argv[1] == "list":
                list_calls_a += 1
                is_susp = list_calls_a >= 3
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_a,
                                "State": "suspended" if is_susp else "running",
                                "Running": not is_susp,
                            }
                        ]
                    ),
                )
            if argv[1] == "suspend":
                suspend_calls_a += 1
                return real_run_bounded(argv, **kw)
            raise AssertionError(f"Unexpected cmd: {argv}")

        real_popen = core_subproc.subprocess.Popen
        eio_exc = OSError(errno.EIO, "simulated errpipe read EIO after fork_exec")
        monkeypatch.setattr(mac_tart_vm, "run_bounded", _dispatch_a)
        monkeypatch.setattr(
            core_subproc.subprocess,
            "Popen",
            lambda *_a, **_kw: (_ for _ in ()).throw(eio_exc),
        )
        with pytest.raises(FabricError) as exc_info:
            drv_a.suspend_device(vm_a, timeout=5.0)
        assert not isinstance(exc_info.value, mac_tart_vm._TartCommandLaunchError)
        assert exc_info.value.__cause__ is eio_exc
        assert marker_a.is_file()
        assert json.loads(marker_a.read_text(encoding="utf-8"))["state"] == "dispatch"
        assert suspend_calls_a == 1

        monkeypatch.setattr(core_subproc.subprocess, "Popen", real_popen)
        retry_a = drv_a.suspend_device(vm_a, timeout=5.0)
        assert retry_a.ok is True
        assert retry_a.data["state"] == "suspended"
        assert suspend_calls_a == 1
        assert not marker_a.exists()

        # (b) `DefaultSelector()` raises `OSError(EIO)` BEFORE `Popen`
        #     (`stage_out == ["pre_launch"]`) -> confirmed pre-launch error -> clears `invoking`!
        paths_b = SimboxPaths(home=tmp_path / "home-r31-1b")
        store_b = (tmp_path / "store-r31-1b").resolve()
        store_b.mkdir()
        vm_b = "vm-r31-selector-eio"
        drv_b = MacTartVmDriver(paths=paths_b, tart_home=store_b, poll_interval=0.005)
        marker_b = drv_b._vm_suspend_pending_path(store_b, vm_b)
        real_selector = core_subproc.selectors.DefaultSelector

        def _dispatch_b(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [{"Source": "local", "Name": vm_b, "State": "running", "Running": True}]
                    ),
                )
            if argv[1] == "suspend":
                return real_run_bounded(argv, **kw)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _dispatch_b)
        monkeypatch.setattr(
            core_subproc.selectors,
            "DefaultSelector",
            lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno.EIO, "selector EIO")),
        )
        with pytest.raises(mac_tart_vm._TartCommandLaunchError, match="selector EIO"):
            drv_b.suspend_device(vm_b, timeout=5.0)
        monkeypatch.setattr(core_subproc.selectors, "DefaultSelector", real_selector)
        assert not marker_b.exists()

    def test_round31_boot_rechecks_deadline_after_store_verify_closes_log_without_spawning(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R31 #2: if `_verify_admitted_store_available` after `_open_vm_log_fd` consumes the
        remaining startup deadline, `boot_device()` closes `log_fd`, releases the reservation, and
        does NOT spawn `tart run`."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        paths = SimboxPaths(home=tmp_path / "home-r31-2")
        store = (tmp_path / "store-r31-2").resolve()
        store.mkdir()
        vm_name = "vm-r31-post-verify-deadline"
        drv = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [{"Source": "local", "Name": vm_name, "State": "stopped", "Running": False}]
                    ),
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        clock = [1000.0]
        monkeypatch.setattr(mac_tart_vm.time, "monotonic", lambda: clock[0])
        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)

        opened_fds: list[int] = []
        real_open_log = drv._open_vm_log_fd

        def _track_open_log(name: str) -> tuple[int, Path]:
            fd, path = real_open_log(name)
            opened_fds.append(fd)
            return fd, path

        real_verify = drv._verify_admitted_store_available

        def _slow_verify(admitted_home: Path, expected_fs_id: tuple[int, int] | None) -> None:
            real_verify(admitted_home, expected_fs_id)
            if opened_fds:
                # Consume remaining 50ms budget during post-log store verification!
                clock[0] += 10.0

        spawned = False

        def _forbid_spawn(*_a: Any, **_kw: Any) -> Any:
            nonlocal spawned
            spawned = True
            raise AssertionError("_spawn_tart_run must NOT run after deadline expires!")

        monkeypatch.setattr(drv, "_open_vm_log_fd", _track_open_log)
        monkeypatch.setattr(drv, "_verify_admitted_store_available", _slow_verify)
        monkeypatch.setattr(drv, "_spawn_tart_run", _forbid_spawn)

        res = drv.boot_device(vm_name, boot_timeout=1.0)
        assert res.ok is False
        assert "before spawning 'tart run'" in res.detail
        assert spawned is False
        assert len(opened_fds) == 1
        with pytest.raises(OSError, match=f"Errno {errno.EBADF}") as fd_exc:
            os.fstat(opened_fds[0])
        assert fd_exc.value.errno == errno.EBADF
        with drv._sla_lock():
            active, _stores, _mut = drv._load_and_reconcile_sla_ledger(now=time.time())
            assert active == {}

    def test_round31_accepted_marker_persist_failure_never_offers_or_allows_resend(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R31 #3 + R32 follow-ups: persist `accepted` durably across processes (atomic replace
        -> 8-byte in-place -> `.accepted.json` sidecar), keep `dispatch` fail-closed across
        separate processes when all 3 writes fail, honor a valid sidecar over an interrupted
        primary token, scope in-memory retries by `attempt_id`, and dir-sync before clearing
        unpersisted retry records on `accepted` readback."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # Isolated `-I -S` helper script with a controlled monotonic clock that advances past the
        # deadline ONLY after confirmation polling (`list_calls >= 2`), proving the child actually
        # read the marker, skipped dispatch, and polled rather than timing out early.
        src_dir = str(Path(mac_tart_vm.__file__).resolve().parents[3])
        child_env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
        child_script = (
            "import json, subprocess, sys\n"
            "from pathlib import Path\n"
            "sys.path.insert(0, sys.argv[4])\n"
            "from simbox.fabric.drivers import mac_tart_vm\n"
            "from simbox.paths import SimboxPaths\n"
            "home_dir, store_dir, vm_name = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]\n"
            "mac_tart_vm.shutil.which = (\n"
            "    lambda n: '/opt/homebrew/bin/tart' if n == 'tart' else None\n"
            ")\n"
            "clock = [1000.0]\n"
            "mac_tart_vm.time.monotonic = lambda: clock[0]\n"
            "calls = {'list': 0, 'suspend': 0}\n"
            "def fake_run(argv, **_kw):\n"
            "    if argv[1] == 'list':\n"
            "        calls['list'] += 1\n"
            "        if calls['list'] >= 2:\n"
            "            clock[0] += 60.0\n"
            "        row = {'Source':'local','Name':vm_name,'State':'running','Running':True}\n"
            "        return subprocess.CompletedProcess(\n"
            "            argv, 0, stdout=json.dumps([row]), stderr=''\n"
            "        )\n"
            "    if argv[1] == 'suspend':\n"
            "        calls['suspend'] += 1\n"
            "        return subprocess.CompletedProcess(argv, 0, stdout='', stderr='')\n"
            "    raise AssertionError(argv)\n"
            "mac_tart_vm.run_bounded = fake_run\n"
            "drv = mac_tart_vm.MacTartVmDriver(\n"
            "    paths=SimboxPaths(home=home_dir), tart_home=store_dir, poll_interval=0.005\n"
            ")\n"
            "res = drv.suspend_device(vm_name, timeout=10.0, allow_resend_unconfirmed=True)\n"
            "out = {\n"
            "    'ok': res.ok, 'list_calls': calls['list'], 'suspend_calls': calls['suspend'],\n"
            "    'detail': res.detail, 'data': res.data,\n"
            "}\n"
            "print(json.dumps(out))\n"
        )

        def _run_child_retry(home_dir: Path, store_dir: Path, vm_name: str) -> dict[str, Any]:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-c",
                    child_script,
                    str(home_dir),
                    str(store_dir),
                    vm_name,
                    src_dir,
                ],
                env=child_env,
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
            return dict(json.loads(proc.stdout.strip()))

        # (a) Primary `atomic_write_bytes` fails with ENOSPC before replacement -> durable
        #     `dispatch` primary stays intact (never mutated in place) while `.accepted.json`
        #     sidecar persists `accepted`, blocking resend in a SEPARATE `-I -S` process!
        paths_a = SimboxPaths(home=tmp_path / "home-r31-3a")
        store_a = (tmp_path / "store-r31-3a").resolve()
        store_a.mkdir()
        vm_a = "vm-r31-inplace-cross-proc"
        drv_a = MacTartVmDriver(paths=paths_a, tart_home=store_a, poll_interval=0.005)
        marker_a = drv_a._vm_suspend_pending_path(store_a, vm_a)
        sidecar_a = drv_a._vm_suspend_accepted_sidecar_path(store_a, vm_a)
        clock_a = [2000.0]
        list_calls_a = 0
        suspend_calls_a = 0
        real_atomic_write = mac_tart_vm.atomic_write_bytes

        def _fake_run_a(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls_a, suspend_calls_a
            if argv[1] == "list":
                list_calls_a += 1
                if list_calls_a >= 2:
                    clock_a[0] += 60.0
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [{"Source": "local", "Name": vm_a, "State": "running", "Running": True}]
                    ),
                )
            if argv[1] == "suspend":
                suspend_calls_a += 1
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        def _enospc_on_accepted_atomic(path: Path, data: bytes, *, mode: int = 0o600) -> None:
            if path == marker_a and b'"accepted"' in data:
                raise OSError(errno.ENOSPC, "No space left on device")
            real_atomic_write(path, data, mode=mode)

        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm.time, "monotonic", lambda: clock_a[0])
            mp.setattr(mac_tart_vm, "run_bounded", _fake_run_a)
            mp.setattr(mac_tart_vm, "atomic_write_bytes", _enospc_on_accepted_atomic)
            res_a = drv_a.suspend_device(vm_a, timeout=10.0)
        assert res_a.ok is False
        assert res_a.data["timed_out"] is True
        assert res_a.data["marker_state"] == "accepted"
        assert list_calls_a >= 2
        assert suspend_calls_a == 1
        assert "allow_resend_unconfirmed" not in res_a.detail
        assert json.loads(marker_a.read_text(encoding="utf-8"))["state"] == "dispatch"
        assert json.loads(sidecar_a.read_text(encoding="utf-8"))["state"] == "accepted"

        child_out_a = _run_child_retry(paths_a.home, store_a, vm_a)
        assert child_out_a["ok"] is False
        assert child_out_a["data"]["marker_state"] == "accepted"
        assert child_out_a["list_calls"] >= 2
        assert child_out_a["suspend_calls"] == 0
        assert "allow_resend_unconfirmed" not in child_out_a["detail"]

        # (b) Even if the primary marker on disk is damaged (`"state": "acspatch"`) while a valid
        #     `.accepted.json` sidecar exists -> separate `-I -S` process classifies it as
        #     `marker_state == "accepted"` (polls without raising or resending), and completion
        #     clears both files!
        paths_b = SimboxPaths(home=tmp_path / "home-r31-3b")
        store_b = (tmp_path / "store-r31-3b").resolve()
        store_b.mkdir()
        vm_b = "vm-r31-sidecar-cross-proc"
        drv_b = MacTartVmDriver(paths=paths_b, tart_home=store_b, poll_interval=0.005)
        marker_b = drv_b._vm_suspend_pending_path(store_b, vm_b)
        sidecar_b = drv_b._vm_suspend_accepted_sidecar_path(store_b, vm_b)
        clock_b = [3000.0]
        list_calls_b = 0
        suspend_calls_b = 0
        vm_b_suspended = False

        def _fake_run_b(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls_b, suspend_calls_b
            if argv[1] == "list":
                list_calls_b += 1
                if not vm_b_suspended and list_calls_b >= 2:
                    clock_b[0] += 60.0
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_b,
                                "State": "suspended" if vm_b_suspended else "running",
                                "Running": not vm_b_suspended,
                            }
                        ]
                    ),
                )
            if argv[1] == "suspend":
                suspend_calls_b += 1
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm.time, "monotonic", lambda: clock_b[0])
            mp.setattr(mac_tart_vm, "run_bounded", _fake_run_b)
            mp.setattr(
                mac_tart_vm,
                "atomic_write_bytes",
                lambda p, d, mode=0o600: (
                    (_ for _ in ()).throw(OSError(errno.EIO, "marker replace failed"))
                    if p == marker_b and b'"accepted"' in d
                    else real_atomic_write(p, d, mode=mode)
                ),
            )
            res_b = drv_b.suspend_device(vm_b, timeout=10.0)
        assert res_b.ok is False
        assert res_b.data["marker_state"] == "accepted"
        assert list_calls_b >= 2
        assert suspend_calls_b == 1
        assert "allow_resend_unconfirmed" not in res_b.detail
        assert json.loads(marker_b.read_text(encoding="utf-8"))["state"] == "dispatch"
        assert json.loads(sidecar_b.read_text(encoding="utf-8"))["state"] == "accepted"

        # Externally damage the primary token and verify a fresh `-I -S` process STILL classifies
        # the valid sidecar as `marker_state == "accepted"` without raising or resending!
        marker_b.write_bytes(marker_b.read_bytes().replace(b'"dispatch"', b'"acspatch"', 1))
        child_out_b = _run_child_retry(paths_b.home, store_b, vm_b)
        assert child_out_b["ok"] is False
        assert child_out_b["data"]["marker_state"] == "accepted"
        assert child_out_b["list_calls"] >= 2
        assert child_out_b["suspend_calls"] == 0
        assert "allow_resend_unconfirmed" not in child_out_b["detail"]

        vm_b_suspended = True
        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm, "run_bounded", _fake_run_b)
            done_b = drv_b.suspend_device(vm_b, timeout=5.0)
        assert done_b.ok is True
        assert not marker_b.exists()
        assert not sidecar_b.exists()

        # (c) Total disk persistence failure (both atomic primary replace and sidecar fail):
        #     - Primary remains intact fail-closed `"dispatch"` on disk (NEVER damaged!).
        #     - A SEPARATE `-I -S` OS process with `allow_resend_unconfirmed=True` polls
        #       (`list_calls >= 2`) and dispatches `0` suspends (never resends!).
        #     - Same-process retry persists `accepted` under lock once storage recovers.
        paths = SimboxPaths(home=tmp_path / "home-r31-3c")
        store = (tmp_path / "store-r31-3c").resolve()
        store.mkdir()
        vm_name = "vm-r31-accept-persist"
        drv = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        marker = drv._vm_suspend_pending_path(store, vm_name)

        clock_c = [4000.0]
        list_calls_c = 0
        suspend_calls = 0
        fail_all_accepted = True
        vm_suspended = False

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls_c, suspend_calls
            if argv[1] == "list":
                list_calls_c += 1
                if not vm_suspended and list_calls_c >= 2:
                    clock_c[0] += 60.0
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_name,
                                "State": "suspended" if vm_suspended else "running",
                                "Running": not vm_suspended,
                            }
                        ]
                    ),
                )
            if argv[1] == "suspend":
                suspend_calls += 1
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        real_write_pending = drv._write_vm_suspend_pending
        real_sidecar = drv._write_vm_suspend_accepted_sidecar

        def _flaky_write_pending(
            tart_home: Path | None,
            name: str,
            *,
            store_fs_id: Any = mac_tart_vm._UNSET_STORE_FS_ID,
            state: Literal["dispatch", "invoking", "accepted"],
            attempt_id: str | None = None,
        ) -> Path:
            if state == "accepted" and fail_all_accepted:
                raise OSError("ENOSPC writing accepted suspend marker")
            return real_write_pending(
                tart_home, name, store_fs_id=store_fs_id, state=state, attempt_id=attempt_id
            )

        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm.time, "monotonic", lambda: clock_c[0])
            mp.setattr(mac_tart_vm, "run_bounded", _fake_run)
            mp.setattr(drv, "_write_vm_suspend_pending", _flaky_write_pending)
            mp.setattr(
                drv,
                "_write_vm_suspend_accepted_sidecar",
                lambda th, n, **kw: (
                    (_ for _ in ()).throw(FabricError("EROFS sidecar"))
                    if fail_all_accepted
                    else real_sidecar(th, n, **kw)
                ),
            )
            res1 = drv.suspend_device(vm_name, timeout=10.0)
        assert res1.ok is False
        assert res1.data["timed_out"] is True
        assert list_calls_c >= 2
        assert res1.data["marker_state"] == "accepted"
        assert res1.data["marker_persisted"] is False
        assert "ENOSPC" in res1.data["marker_persist_error"]
        assert "allow_resend_unconfirmed" not in res1.detail
        assert suspend_calls == 1
        assert json.loads(marker.read_text(encoding="utf-8"))["state"] == "dispatch"

        # Separate `-I -S` OS process MUST ALSO refuse resend when all 3 writes failed!
        child_out_c = _run_child_retry(paths.home, store, vm_name)
        assert child_out_c["ok"] is False
        assert child_out_c["list_calls"] >= 2
        assert child_out_c["suspend_calls"] == 0
        assert child_out_c["data"]["marker_state"] == "dispatch"
        assert "allow_resend_unconfirmed" not in child_out_c["detail"]

        # Same-process retry persists `accepted` under lock once storage recovers.
        fail_all_accepted = False
        list_calls_c = 0
        clock_c[0] = 4500.0
        drv2 = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm.time, "monotonic", lambda: clock_c[0])
            mp.setattr(mac_tart_vm, "run_bounded", _fake_run)
            res2 = drv2.suspend_device(vm_name, timeout=10.0, allow_resend_unconfirmed=True)
        assert res2.ok is False
        assert res2.data["timed_out"] is True
        assert list_calls_c >= 2
        assert suspend_calls == 1
        assert "allow_resend_unconfirmed" not in res2.detail
        assert "marker_persisted" not in res2.data
        assert json.loads(marker.read_text(encoding="utf-8"))["state"] == "accepted"

        vm_suspended = True
        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm, "run_bounded", _fake_run)
            res3 = drv2.suspend_device(vm_name, timeout=5.0)
        assert res3.ok is True
        assert res3.data["state"] == "suspended"
        assert suspend_calls == 1
        assert not marker.exists()

        # (d) Scoped in-memory acceptance: if all 3 writes failed in Process A, then another
        #     process observes suspend and removes the disk marker and the VM resumes, Process A
        #     MUST discard its stale in-memory entry and dispatch a fresh `tart suspend`!
        paths_d = SimboxPaths(home=tmp_path / "home-r32-scoped")
        store_d = (tmp_path / "store-r32-scoped").resolve()
        store_d.mkdir()
        vm_d = "vm-r32-scoped-accept"
        drv_d = MacTartVmDriver(paths=paths_d, tart_home=store_d, poll_interval=0.005)
        marker_d = drv_d._vm_suspend_pending_path(store_d, vm_d)
        clock_d = [5000.0]
        list_calls_d = 0
        suspend_calls_d = 0
        vm_d_suspended = False

        def _fake_run_d(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls_d, suspend_calls_d
            if argv[1] == "list":
                list_calls_d += 1
                if not vm_d_suspended and list_calls_d >= 2:
                    clock_d[0] += 60.0
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_d,
                                "State": "suspended" if vm_d_suspended else "running",
                                "Running": not vm_d_suspended,
                            }
                        ]
                    ),
                )
            if argv[1] == "suspend":
                suspend_calls_d += 1
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm.time, "monotonic", lambda: clock_d[0])
            mp.setattr(mac_tart_vm, "run_bounded", _fake_run_d)
            mp.setattr(
                drv_d,
                "_persist_vm_suspend_accepted",
                lambda th, n, *, store_fs_id=mac_tart_vm._UNSET_STORE_FS_ID, attempt_id: (
                    mac_tart_vm._mark_suspend_accepted_unpersisted(marker_d, attempt_id)
                    or "simulated all-writes-failed"
                ),
            )
            first_d = drv_d.suspend_device(vm_d, timeout=10.0)
        assert first_d.ok is False
        assert suspend_calls_d == 1
        assert marker_d.is_file()

        # Same-state attempt-ID isolation control (CR R34 nitpick): replacing attempt A's marker
        # with a `dispatch` marker for attempt B MUST report `dispatch` (NOT cached `accepted`)
        # and MUST NOT rewrite attempt B's marker as `accepted`!
        drv_d._write_vm_suspend_pending(
            store_d, vm_d, state="dispatch", attempt_id="attempt-b-dispatch-id"
        )
        list_calls_d = 0
        clock_d[0] = 5150.0
        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm.time, "monotonic", lambda: clock_d[0])
            mp.setattr(mac_tart_vm, "run_bounded", _fake_run_d)
            same_state_b = drv_d.suspend_device(vm_d, timeout=10.0)
        assert same_state_b.ok is False
        assert same_state_b.data["marker_state"] == "dispatch"
        assert "marker_persisted" not in same_state_b.data
        assert suspend_calls_d == 1
        same_state_doc = json.loads(marker_d.read_text(encoding="utf-8"))
        assert same_state_doc["state"] == "dispatch"
        assert same_state_doc["attempt_id"] == "attempt-b-dispatch-id"

        # Simulate Process B replacing a fresh unpersisted attempt A's marker at the SAME path with
        # an `invoking` marker carrying a DIFFERENT `attempt_id` (independent setup from `dispatch`
        # above so a regression checking attempt_id only for `dispatch` is caught too!).
        marker_d.unlink()
        list_calls_d = 0
        clock_d[0] = 5200.0
        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm.time, "monotonic", lambda: clock_d[0])
            mp.setattr(mac_tart_vm, "run_bounded", _fake_run_d)
            mp.setattr(
                drv_d,
                "_persist_vm_suspend_accepted",
                lambda th, n, *, store_fs_id=mac_tart_vm._UNSET_STORE_FS_ID, attempt_id: (
                    mac_tart_vm._mark_suspend_accepted_unpersisted(marker_d, attempt_id)
                    or "simulated all-writes-failed"
                ),
            )
            first_d_inv = drv_d.suspend_device(vm_d, timeout=10.0)
        assert first_d_inv.ok is False
        assert suspend_calls_d == 2
        assert marker_d.is_file()
        drv_d._write_vm_suspend_pending(
            store_d, vm_d, state="invoking", attempt_id="attempt-b-different-id"
        )
        list_calls_d = 0
        clock_d[0] = 5250.0
        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm.time, "monotonic", lambda: clock_d[0])
            mp.setattr(mac_tart_vm, "run_bounded", _fake_run_d)
            replaced_default = drv_d.suspend_device(vm_d, timeout=10.0)
        assert replaced_default.ok is False
        assert replaced_default.data["marker_state"] == "invoking"
        assert "allow_resend_unconfirmed=True" in replaced_default.detail
        assert suspend_calls_d == 2

        # Now authorize resend for attempt B -> dispatches a fresh suspend and clears marker!
        next_list_b = 0

        def _run_d_attempt_b(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal next_list_b, suspend_calls_d
            if argv[1] == "list":
                next_list_b += 1
                is_s = next_list_b >= 2
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_d,
                                "State": "suspended" if is_s else "running",
                                "Running": not is_s,
                            }
                        ]
                    ),
                )
            if argv[1] == "suspend":
                suspend_calls_d += 1
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        clock_d[0] = 5350.0
        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm.time, "monotonic", lambda: clock_d[0])
            mp.setattr(mac_tart_vm, "run_bounded", _run_d_attempt_b)
            replaced_ok = drv_d.suspend_device(vm_d, timeout=10.0, allow_resend_unconfirmed=True)
        assert replaced_ok.ok is True
        assert suspend_calls_d == 3

        # Also test cache invalidation when another process removes the marker completely.
        with monkeypatch.context() as mp:
            list_calls_d = 0
            clock_d[0] = 5400.0
            mp.setattr(mac_tart_vm.time, "monotonic", lambda: clock_d[0])
            mp.setattr(mac_tart_vm, "run_bounded", _fake_run_d)
            mp.setattr(
                drv_d,
                "_persist_vm_suspend_accepted",
                lambda th, n, *, store_fs_id=mac_tart_vm._UNSET_STORE_FS_ID, attempt_id: (
                    mac_tart_vm._mark_suspend_accepted_unpersisted(marker_d, attempt_id)
                    or "simulated all-writes-failed"
                ),
            )
            first_d2 = drv_d.suspend_device(vm_d, timeout=10.0)
        assert first_d2.ok is False
        assert suspend_calls_d == 4
        marker_d.unlink()
        list_calls_d = 0
        clock_d[0] = 5500.0
        vm_d_suspended = True
        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm.time, "monotonic", lambda: clock_d[0])
            mp.setattr(mac_tart_vm, "run_bounded", _fake_run_d)
            # First list sees running, second sees suspended after NEW dispatch!
            next_list = 0

            def _run_d2(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
                nonlocal next_list, suspend_calls_d
                if argv[1] == "list":
                    next_list += 1
                    is_s = next_list >= 2
                    return _completed(
                        argv,
                        stdout=_tart_list_payload(
                            [
                                {
                                    "Source": "local",
                                    "Name": vm_d,
                                    "State": "suspended" if is_s else "running",
                                    "Running": not is_s,
                                }
                            ]
                        ),
                    )
                if argv[1] == "suspend":
                    suspend_calls_d += 1
                    return _completed(argv, returncode=0)
                raise AssertionError(f"Unexpected cmd: {argv}")

            mp.setattr(mac_tart_vm, "run_bounded", _run_d2)
            second_d = drv_d.suspend_device(vm_d, timeout=10.0)
        assert second_d.ok is True
        assert suspend_calls_d == 5

        # (e) Dir-fsync failure after primary marker was replaced with `accepted`: next call runs
        #     strict dir sync BEFORE clearing the unpersisted retry record; retains retry record
        #     and surfaces persistence error while sync fails, clears once sync succeeds!
        paths_e = SimboxPaths(home=tmp_path / "home-r32-dirsync")
        store_e = (tmp_path / "store-r32-dirsync").resolve()
        store_e.mkdir()
        vm_e = "vm-r32-dirsync"
        drv_e = MacTartVmDriver(paths=paths_e, tart_home=store_e, poll_interval=0.005)
        marker_e = drv_e._vm_suspend_pending_path(store_e, vm_e)
        clock_e = [6000.0]
        list_calls_e = 0
        suspend_calls_e = 0
        fail_dir_sync = False
        real_fsync_dir = mac_tart_vm._fsync_dir_strict

        def _fake_run_e(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls_e, suspend_calls_e, fail_dir_sync
            if argv[1] == "list":
                list_calls_e += 1
                if list_calls_e >= 2:
                    clock_e[0] += 60.0
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [{"Source": "local", "Name": vm_e, "State": "running", "Running": True}]
                    ),
                )
            if argv[1] == "suspend":
                suspend_calls_e += 1
                fail_dir_sync = True
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        def _flaky_fsync_dir(directory: Path) -> None:
            if fail_dir_sync and directory == marker_e.parent:
                raise OSError(errno.EIO, "dir fsync EIO")
            real_fsync_dir(directory)

        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm.time, "monotonic", lambda: clock_e[0])
            mp.setattr(mac_tart_vm, "run_bounded", _fake_run_e)
            mp.setattr(mac_tart_vm, "_fsync_dir_strict", _flaky_fsync_dir)
            r_e1 = drv_e.suspend_device(vm_e, timeout=10.0)
            assert r_e1.ok is False
            assert r_e1.data["marker_persisted"] is False
            assert "dir fsync EIO" in r_e1.data["marker_persist_error"]
            assert json.loads(marker_e.read_text(encoding="utf-8"))["state"] == "accepted"

            # Next call reads `accepted` while dir sync STILL fails -> retains retry record!
            list_calls_e = 0
            clock_e[0] = 6500.0
            r_e2 = drv_e.suspend_device(vm_e, timeout=10.0, allow_resend_unconfirmed=True)
            assert r_e2.ok is False
            assert suspend_calls_e == 1
            assert r_e2.data["marker_persisted"] is False
            assert "dir fsync EIO" in r_e2.data["marker_persist_error"]

            # CR R33 #5: Even if `_fsync_dir_strict` succeeds while atomic file rewrite+fsync fails,
            # the retry record MUST NOT be cleared based on dir sync alone!
            fail_dir_sync = False
            fail_atomic_e = True

            def _flaky_atomic_e(path: Path, data: bytes, *, mode: int = 0o600) -> None:
                if fail_atomic_e and path.parent == marker_e.parent:
                    raise OSError(errno.EIO, "file content write/fsync EIO")
                real_atomic_write(path, data, mode=mode)

            mp.setattr(mac_tart_vm, "atomic_write_bytes", _flaky_atomic_e)
            list_calls_e = 0
            clock_e[0] = 6750.0
            r_e2b = drv_e.suspend_device(vm_e, timeout=10.0, allow_resend_unconfirmed=True)
            assert r_e2b.ok is False
            assert suspend_calls_e == 1
            assert r_e2b.data["marker_persisted"] is False
            assert "file content write/fsync EIO" in r_e2b.data["marker_persist_error"]

            # Once BOTH atomic file write/fsync AND dir sync recover -> clears retry record cleanly!
            fail_atomic_e = False
            list_calls_e = 0
            clock_e[0] = 7000.0
            r_e3 = drv_e.suspend_device(vm_e, timeout=10.0, allow_resend_unconfirmed=True)
            assert r_e3.ok is False
            assert suspend_calls_e == 1
            assert r_e3.data["marker_state"] == "accepted"
            assert "marker_persisted" not in r_e3.data

    def test_round31_stop_revalidates_housekeeping_and_refreshes_poll_budget(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R31 #4 & #5: `stop_device()` revalidates store identity & fresh housekeeping
        observation on both `already_stopped` and post-command paths, and refreshes
        `confirm_deadline` after `_verify_admitted_store_available` before `_list_local_vms`."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # (a) `already_stopped` path: housekeeping queries fresh inventory because a stale marker
        #     existed, and observes the VM is now running -> MUST return `ok=False`, NOT stale ok!
        paths_a = SimboxPaths(home=tmp_path / "home-r31-4a")
        store_a = (tmp_path / "store-r31-4a").resolve()
        store_a.mkdir()
        vm_a = "vm-r31-already-stopped-restarted"
        drv_a = MacTartVmDriver(paths=paths_a, tart_home=store_a, poll_interval=0.005)
        fs_a = mac_tart_vm._stat_store_fs_identity(store_a)
        marker_a = drv_a._write_vm_suspend_pending(
            store_a, vm_a, store_fs_id=fs_a, state="accepted"
        )
        list_calls_a = 0

        def _fake_run_a(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls_a
            if argv[1] == "list":
                list_calls_a += 1
                running = list_calls_a >= 2
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_a,
                                "State": "running" if running else "stopped",
                                "Running": running,
                            }
                        ]
                    ),
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_a)
        res_a = drv_a.stop_device(vm_a)
        assert res_a.ok is False
        assert res_a.data["running"] is True
        assert res_a.data["state"] == "running"
        assert res_a.data["lifecycle_transition"] == "unknown"
        assert marker_a.is_file()

        # (b) Post-command success path: Store B replaces Store A during marker cleanup after
        #     `tart stop` confirmed stopped -> returns `ok=False`, `store_changed=True`!
        paths_b = SimboxPaths(home=tmp_path / "home-r31-4b")
        store_b1 = (tmp_path / "store-r31-4b1").resolve()
        store_b1.mkdir()
        store_b2 = (tmp_path / "store-r31-4b2").resolve()
        store_b2.mkdir()
        backup_b1 = tmp_path / "store-r31-4b1-backup"
        vm_b = "vm-r31-post-stop-swap"
        drv_b = MacTartVmDriver(paths=paths_b, tart_home=store_b1, poll_interval=0.005)
        fs_b1 = mac_tart_vm._stat_store_fs_identity(store_b1)
        marker_b = drv_b._write_vm_suspend_pending(
            store_b1, vm_b, store_fs_id=fs_b1, state="accepted"
        )
        list_calls_b = 0

        def _fake_run_b(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls_b
            if argv[1] == "list":
                list_calls_b += 1
                if list_calls_b == 1:
                    return _completed(
                        argv,
                        stdout=_tart_list_payload(
                            [{"Source": "local", "Name": vm_b, "State": "running", "Running": True}]
                        ),
                    )
                if list_calls_b == 2:
                    return _completed(
                        argv,
                        stdout=_tart_list_payload(
                            [
                                {
                                    "Source": "local",
                                    "Name": vm_b,
                                    "State": "stopped",
                                    "Running": False,
                                }
                            ]
                        ),
                    )
                raise AssertionError("Must not re-list replaced store B!")
            if argv[1] == "stop":
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        real_suspend_lock_b = drv_b._vm_suspend_lock

        @contextlib.contextmanager
        def _swap_on_lock_b(*args: Any, **kwargs: Any) -> Iterator[bool]:
            with real_suspend_lock_b(*args, **kwargs) as waited:
                store_b1.rename(backup_b1)
                store_b2.rename(store_b1)
                yield waited

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_b)
        monkeypatch.setattr(drv_b, "_vm_suspend_lock", _swap_on_lock_b)
        res_b = drv_b.stop_device(vm_b)
        assert res_b.ok is False
        assert res_b.data["state"] == "unknown"
        assert res_b.data["lifecycle_transition"] == "unknown"
        assert "changed filesystem identity" in res_b.detail
        assert marker_b.is_file()
        assert list_calls_b == 2

        # (c) Stop confirmation poll loop refreshes `rem` AFTER `_verify_admitted_store_available`:
        #     if store check exhausts `confirm_deadline`, `_list_local_vms` is NOT called!
        paths_c = SimboxPaths(home=tmp_path / "home-r31-5")
        store_c = (tmp_path / "store-r31-5").resolve()
        store_c.mkdir()
        vm_c = "vm-r31-stop-poll-budget"
        drv_c = MacTartVmDriver(
            paths=paths_c, tart_home=store_c, tart_timeout=1.0, poll_interval=0.005
        )
        clock_c = [5000.0]
        stop_ran_c = False
        list_calls_c = 0

        def _fake_run_c(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal stop_ran_c, list_calls_c
            if argv[1] == "list":
                list_calls_c += 1
                if stop_ran_c:
                    raise AssertionError("Must not call tart list after confirm_deadline expires!")
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [{"Source": "local", "Name": vm_c, "State": "running", "Running": True}]
                    ),
                )
            if argv[1] == "stop":
                stop_ran_c = True
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        real_verify_c = drv_c._verify_admitted_store_available

        def _slow_verify_c(admitted_home: Path, expected_fs_id: tuple[int, int] | None) -> None:
            real_verify_c(admitted_home, expected_fs_id)
            if stop_ran_c:
                # Consume full 1.0s confirm budget inside the poll's first store check!
                clock_c[0] += 5.0

        monkeypatch.setattr(mac_tart_vm.time, "monotonic", lambda: clock_c[0])
        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_c)
        monkeypatch.setattr(drv_c, "_verify_admitted_store_available", _slow_verify_c)
        res_c = drv_c.stop_device(vm_c)
        assert res_c.ok is False
        assert list_calls_c == 1
        assert res_c.data["lifecycle_transition"] == "unknown"

    def test_round31_stop_propagates_sla_reconciliation_running_observation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R31 #4 follow-up: when `_execute_fenced_recovery_cleanup()` during SLA
        reconciliation queries the same VM, observes it running, and leaves it running (e.g.
        `child_pid is None`), `stop_device()` propagates that observation and returns `ok=False`
        on BOTH `already_stopped` and post-command paths."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        for mode in ("already_stopped", "post_command"):
            paths = SimboxPaths(home=tmp_path / f"home-r31-sla-{mode}")
            store = (tmp_path / f"store-r31-sla-{mode}").resolve()
            store.mkdir()
            vm_name = f"vm-r31-sla-{mode}"
            drv = MacTartVmDriver(paths=paths, tart_home=store, poll_interval=0.005)
            fs_id = mac_tart_vm._stat_store_fs_identity(store)
            assert fs_id is not None

            # Seed SLA ledger with a persisted `cleanup_retry_needed=True` reservation for the
            # same VM with NO `child_pid` (so recovery queries `tart list`, sees VM running, and
            # leaves it running!).
            now_s = time.time()
            res_key = mac_tart_vm._sla_reservation_key(str(store), vm_name, store_fs_id=fs_id)
            with drv._sla_lock():
                drv._save_sla_ledger(
                    {
                        res_key: {
                            "tart_home": str(store),
                            "vm_name": vm_name,
                            "pid": os.getpid(),
                            "token": "deadbeef0123456789abcdef01234567",
                            "prior_state": "stopped",
                            "acquired_at": now_s - 5.0,
                            "expires_at": now_s + 300.0,
                            "store_dev": fs_id[0],
                            "store_ino": fs_id[1],
                            "cleanup_retry_needed": True,
                        }
                    },
                    known_stores=[str(store)],
                )

            list_calls = 0

            def _make_run(
                cur_mode: str, cur_vm: str
            ) -> Callable[..., subprocess.CompletedProcess[str]]:
                def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
                    nonlocal list_calls
                    if argv[1] == "list":
                        list_calls += 1
                        if cur_mode == "already_stopped":
                            # Call 1 (initial): stopped; Call 2 (SLA recovery): running!
                            running = list_calls >= 2
                        else:
                            # Call 1 (initial): running; Call 2 (stop confirm): stopped;
                            # Call 3 (SLA recovery): running again!
                            running = list_calls != 2
                        return _completed(
                            argv,
                            stdout=_tart_list_payload(
                                [
                                    {
                                        "Source": "local",
                                        "Name": cur_vm,
                                        "State": "running" if running else "stopped",
                                        "Running": running,
                                    }
                                ]
                            ),
                        )
                    if argv[1] == "stop":
                        return _completed(argv, returncode=0)
                    raise AssertionError(f"Unexpected cmd: {argv}")

                return _fake_run

            monkeypatch.setattr(mac_tart_vm, "run_bounded", _make_run(mode, vm_name))
            res = drv.stop_device(vm_name)
            assert res.ok is False
            assert res.data["running"] is True
            assert res.data["state"] == "running"
            assert res.data["lifecycle_transition"] == "unknown"
            expected_lists = 2 if mode == "already_stopped" else 3
            assert list_calls == expected_lists

    def test_round32_stop_matches_recovery_by_fs_id_and_invalidates_after_reap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R32 outside-diff: match recovery inventory by verified `store_fs_id` across alternate
        path spellings, and return an explicit unconfirmed result (`state='unknown'`) if recovery
        terminates an owned child and its follow-up `tart list` fails with `EIO`."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # (a) Alternate path spelling resolving to the SAME verified `store_fs_id` (simulating
        #     APFS `/Volumes/work/Tart` vs `/Volumes/work/tart`): stop still catches the running
        #     recovery observation instead of returning stale `already_stopped`!
        paths_a = SimboxPaths(home=tmp_path / "home-r32-fsid")
        store_real = (tmp_path / "TartStore").resolve()
        store_real.mkdir()
        fs_id_a = mac_tart_vm._stat_store_fs_identity(store_real)
        assert fs_id_a is not None
        alt_spelling = tmp_path / "tartstore"  # distinct path string, mocked to share fs_id_a
        vm_a = "vm-r32-fsid-match"
        drv_a = MacTartVmDriver(paths=paths_a, tart_home=store_real, poll_interval=0.005)
        now_s = time.time()
        res_key_a = mac_tart_vm._sla_reservation_key(str(alt_spelling), vm_a, store_fs_id=fs_id_a)
        with drv_a._sla_lock():
            drv_a._save_sla_ledger(
                {
                    res_key_a: {
                        "tart_home": str(alt_spelling),
                        "vm_name": vm_a,
                        "pid": os.getpid(),
                        "token": "feedface0123456789abcdef01234567",
                        "prior_state": "stopped",
                        "acquired_at": now_s - 5.0,
                        "expires_at": now_s + 300.0,
                        "store_dev": fs_id_a[0],
                        "store_ino": fs_id_a[1],
                        "cleanup_retry_needed": True,
                    }
                },
                known_stores=[str(alt_spelling)],
            )

        real_lstat = mac_tart_vm.os.lstat
        monkeypatch.setattr(
            mac_tart_vm.os,
            "lstat",
            lambda p, *a, **kw: (
                real_lstat(store_real, *a, **kw)
                if Path(p) == alt_spelling
                else real_lstat(p, *a, **kw)
            ),
        )
        real_stat_fs = mac_tart_vm._stat_store_fs_identity
        list_calls_a = 0

        def _fake_run_a(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls_a
            if argv[1] == "list":
                list_calls_a += 1
                running = list_calls_a >= 2
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_a,
                                "State": "running" if running else "stopped",
                                "Running": running,
                            }
                        ]
                    ),
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_a)
        res_a = drv_a.stop_device(vm_a)
        assert res_a.ok is False
        assert res_a.data["running"] is True
        assert res_a.data["state"] == "running"
        assert list_calls_a == 2

        # (a2) Different-store control (CR R33 nitpick): a second store with a DIFFERENT
        #      `store_fs_id` and the SAME VM name (`vm_a`) reports running during recovery while
        #      the target store's VM is stopped -> `stop_device()` MUST NOT apply the other store's
        #      observation to the target store!
        paths_other = SimboxPaths(home=tmp_path / "home-r33-other-store-ctrl")
        store_target = (tmp_path / "store-r33-target").resolve()
        store_other = (tmp_path / "store-r33-other").resolve()
        store_target.mkdir()
        store_other.mkdir()
        fs_target = real_stat_fs(store_target)
        fs_other = real_stat_fs(store_other)
        assert fs_target is not None and fs_other is not None and fs_target != fs_other
        drv_target = MacTartVmDriver(paths=paths_other, tart_home=store_target, poll_interval=0.005)
        res_key_other = mac_tart_vm._sla_reservation_key(
            str(store_other), vm_a, store_fs_id=fs_other
        )
        with drv_target._sla_lock():
            drv_target._save_sla_ledger(
                {
                    res_key_other: {
                        "tart_home": str(store_other),
                        "vm_name": vm_a,
                        "pid": os.getpid(),
                        "token": "deadc0de0123456789abcdef01234567",
                        "prior_state": "stopped",
                        "acquired_at": now_s - 5.0,
                        "expires_at": now_s + 300.0,
                        "store_dev": fs_other[0],
                        "store_ino": fs_other[1],
                        "cleanup_retry_needed": True,
                    }
                },
                known_stores=[str(store_other)],
            )
        list_calls_other = 0
        seen_tart_homes: list[str] = []

        def _fake_run_other(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls_other
            if argv[1] == "list":
                list_calls_other += 1
                env = kw.get("env") or {}
                th = str(env.get("TART_HOME", ""))
                seen_tart_homes.append(th)
                running = Path(th) == store_other
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_a,
                                "State": "running" if running else "stopped",
                                "Running": running,
                            }
                        ]
                    ),
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm, "run_bounded", _fake_run_other)
            res_target = drv_target.stop_device(vm_a)
        assert res_target.ok is True
        assert res_target.data["already_stopped"] is True
        assert list_calls_other == 2
        assert seen_tart_homes == [str(store_target), str(store_other)]

        # (b) Recovery observes VM running, reaps its owned child, and follow-up `tart list` fails
        #     with `EIO` -> `stop_device()` returns unconfirmed (`state='unknown'`,
        #     `running=False`), NOT stale pre-termination `running=True` and NOT `ok=True`!
        paths_b = SimboxPaths(home=tmp_path / "home-r32-invalidated")
        store_b = (tmp_path / "store-r32-invalidated").resolve()
        store_b.mkdir()
        fs_id_b = real_stat_fs(store_b)
        assert fs_id_b is not None
        vm_b = "vm-r32-reap-confirm-eio"
        drv_b = MacTartVmDriver(paths=paths_b, tart_home=store_b, poll_interval=0.005)
        token_b = "cafebabe0123456789abcdef01234567"
        res_key_b = mac_tart_vm._sla_reservation_key(str(store_b), vm_b, store_fs_id=fs_id_b)
        with drv_b._sla_lock():
            drv_b._save_sla_ledger(
                {
                    res_key_b: {
                        "tart_home": str(store_b),
                        "vm_name": vm_b,
                        "pid": os.getpid(),
                        "token": token_b,
                        "prior_state": "stopped",
                        "acquired_at": now_s - 5.0,
                        "expires_at": now_s + 300.0,
                        "store_dev": fs_id_b[0],
                        "store_ino": fs_id_b[1],
                        "cleanup_retry_needed": True,
                    }
                },
                known_stores=[str(store_b)],
            )
        fake_proc_b = _FakePopen(["tart", "run", vm_b])
        drv_b._record_pending_failed_cleanup(
            token_b,
            vm_name=vm_b,
            tart_home=store_b,
            store_fs_id=fs_id_b,
            prior_state="stopped",
            proc=fake_proc_b,
            tart_bin="/opt/homebrew/bin/tart",
        )
        list_calls_b = 0

        def _fake_run_b(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls_b
            if argv[1] == "list":
                list_calls_b += 1
                if list_calls_b == 1:
                    return _completed(
                        argv,
                        stdout=_tart_list_payload(
                            [
                                {
                                    "Source": "local",
                                    "Name": vm_b,
                                    "State": "stopped",
                                    "Running": False,
                                }
                            ]
                        ),
                    )
                if list_calls_b == 2:
                    return _completed(
                        argv,
                        stdout=_tart_list_payload(
                            [{"Source": "local", "Name": vm_b, "State": "running", "Running": True}]
                        ),
                    )
                raise OSError(errno.EIO, "post-reap list EIO")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run_b)
        res_b = drv_b.stop_device(vm_b)
        assert fake_proc_b.terminated is True
        assert list_calls_b == 3
        assert res_b.ok is False
        assert res_b.data["state"] == "unknown"
        assert res_b.data["running"] is False
        assert res_b.data["lifecycle_transition"] == "unknown"

    def test_round33_nonrunning_child_invalidation_and_dispatch_write_rollback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R33 #2 & #3:
        - In the non-running recovery branch, acting on a live child (or failing to confirm a
          verified child gone) invalidates the pre-action stopped observation so `stop_device()`
          requires a verified post-action listing or reports `unknown`, while an already-exited
          child preserves the stopped observation with zero extra `tart list` calls.
        - If writing `dispatch` during an authorized `invoking` retry replaces the marker and then
          fails before Tart launches (e.g. dir sync EIO), the prior `invoking` marker is restored;
          if the write fails before replacement, the prior `invoking` marker stays untouched.
        """
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        now_s = time.time()
        real_stat_fs = mac_tart_vm._stat_store_fs_identity

        # 1a. Non-running branch with a live `proc` whose termination FAILS -> invalidates
        #     pre-action stopped observation so `stop_device()` returns `ok=False, state="unknown"`.
        paths_1a = SimboxPaths(home=tmp_path / "home-r33-nr-fail")
        store_1a = (tmp_path / "store-r33-nr-fail").resolve()
        store_1a.mkdir()
        fs_1a = real_stat_fs(store_1a)
        assert fs_1a is not None
        vm_1a = "vm-r33-nr-term-fail"
        drv_1a = MacTartVmDriver(paths=paths_1a, tart_home=store_1a, poll_interval=0.005)
        tok_1a = "11112222333344445555666677778888"
        key_1a = mac_tart_vm._sla_reservation_key(str(store_1a), vm_1a, store_fs_id=fs_1a)
        with drv_1a._sla_lock():
            drv_1a._save_sla_ledger(
                {
                    key_1a: {
                        "tart_home": str(store_1a),
                        "vm_name": vm_1a,
                        "pid": os.getpid(),
                        "token": tok_1a,
                        "prior_state": "stopped",
                        "acquired_at": now_s - 5.0,
                        "expires_at": now_s + 300.0,
                        "store_dev": fs_1a[0],
                        "store_ino": fs_1a[1],
                        "cleanup_retry_needed": True,
                    }
                },
                known_stores=[str(store_1a)],
            )
        live_proc_1a = _FakePopen(["tart", "run", vm_1a])
        drv_1a._record_pending_failed_cleanup(
            tok_1a,
            vm_name=vm_1a,
            tart_home=store_1a,
            store_fs_id=fs_1a,
            prior_state="stopped",
            proc=live_proc_1a,
            tart_bin="/opt/homebrew/bin/tart",
        )
        list_calls_1a = 0

        def _run_1a(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls_1a
            if argv[1] == "list":
                list_calls_1a += 1
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [{"Source": "local", "Name": vm_1a, "State": "stopped", "Running": False}]
                    ),
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm, "run_bounded", _run_1a)
            mp.setattr(drv_1a, "_terminate_spawned_proc", lambda *_a, **_kw: False)
            res_1a = drv_1a.stop_device(vm_1a)
        assert res_1a.ok is False
        assert res_1a.data["state"] == "unknown"
        assert res_1a.data["lifecycle_transition"] == "unknown"
        assert list_calls_1a == 2

        # 1b. Non-running branch with live `proc` whose termination SUCCEEDS, and post-action
        #     `tart list` observes VM is now running -> `stop_device()` reports `running=True`!
        paths_1b = SimboxPaths(home=tmp_path / "home-r33-nr-post-run")
        store_1b = (tmp_path / "store-r33-nr-post-run").resolve()
        store_1b.mkdir()
        fs_1b = real_stat_fs(store_1b)
        assert fs_1b is not None
        vm_1b = "vm-r33-nr-post-running"
        drv_1b = MacTartVmDriver(paths=paths_1b, tart_home=store_1b, poll_interval=0.005)
        tok_1b = "22223333444455556666777788889999"
        key_1b = mac_tart_vm._sla_reservation_key(str(store_1b), vm_1b, store_fs_id=fs_1b)
        with drv_1b._sla_lock():
            drv_1b._save_sla_ledger(
                {
                    key_1b: {
                        "tart_home": str(store_1b),
                        "vm_name": vm_1b,
                        "pid": os.getpid(),
                        "token": tok_1b,
                        "prior_state": "stopped",
                        "acquired_at": now_s - 5.0,
                        "expires_at": now_s + 300.0,
                        "store_dev": fs_1b[0],
                        "store_ino": fs_1b[1],
                        "cleanup_retry_needed": True,
                    }
                },
                known_stores=[str(store_1b)],
            )
        live_proc_1b = _FakePopen(["tart", "run", vm_1b])
        drv_1b._record_pending_failed_cleanup(
            tok_1b,
            vm_name=vm_1b,
            tart_home=store_1b,
            store_fs_id=fs_1b,
            prior_state="stopped",
            proc=live_proc_1b,
            tart_bin="/opt/homebrew/bin/tart",
        )
        list_calls_1b = 0

        def _run_1b(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls_1b
            if argv[1] == "list":
                list_calls_1b += 1
                running = list_calls_1b >= 3
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_1b,
                                "State": "running" if running else "stopped",
                                "Running": running,
                            }
                        ]
                    ),
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm, "run_bounded", _run_1b)
            res_1b = drv_1b.stop_device(vm_1b)
        assert live_proc_1b.terminated is True
        assert list_calls_1b == 3
        assert res_1b.ok is False
        assert res_1b.data["running"] is True
        assert res_1b.data["state"] == "running"

        # 1c. Control: already-exited `proc` in non-running branch does NOT re-list and preserves
        #     stopped observation (`ok=True, already_stopped=True`, `list_calls == 2`).
        paths_1c = SimboxPaths(home=tmp_path / "home-r33-nr-dead-ctrl")
        store_1c = (tmp_path / "store-r33-nr-dead-ctrl").resolve()
        store_1c.mkdir()
        fs_1c = real_stat_fs(store_1c)
        assert fs_1c is not None
        vm_1c = "vm-r33-nr-already-dead"
        drv_1c = MacTartVmDriver(paths=paths_1c, tart_home=store_1c, poll_interval=0.005)
        tok_1c = "3333444455556666777788889999aaaa"
        key_1c = mac_tart_vm._sla_reservation_key(str(store_1c), vm_1c, store_fs_id=fs_1c)
        with drv_1c._sla_lock():
            drv_1c._save_sla_ledger(
                {
                    key_1c: {
                        "tart_home": str(store_1c),
                        "vm_name": vm_1c,
                        "pid": os.getpid(),
                        "token": tok_1c,
                        "prior_state": "stopped",
                        "acquired_at": now_s - 5.0,
                        "expires_at": now_s + 300.0,
                        "store_dev": fs_1c[0],
                        "store_ino": fs_1c[1],
                        "cleanup_retry_needed": True,
                    }
                },
                known_stores=[str(store_1c)],
            )
        dead_proc_1c = _FakePopen(["tart", "run", vm_1c], poll_sequence=[0])
        drv_1c._record_pending_failed_cleanup(
            tok_1c,
            vm_name=vm_1c,
            tart_home=store_1c,
            store_fs_id=fs_1c,
            prior_state="stopped",
            proc=dead_proc_1c,
            tart_bin="/opt/homebrew/bin/tart",
        )
        list_calls_1c = 0

        def _run_1c(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls_1c
            if argv[1] == "list":
                list_calls_1c += 1
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [{"Source": "local", "Name": vm_1c, "State": "stopped", "Running": False}]
                    ),
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm, "run_bounded", _run_1c)
            res_1c = drv_1c.stop_device(vm_1c)
        assert res_1c.ok is True
        assert res_1c.data["already_stopped"] is True
        assert list_calls_1c == 2

        # 1d. Cross-process `child_pid` (proc is None) in non-running branch: `"failed"`
        #     invalidates pre-action stopped observation (`ok=False, state="unknown"`), whereas
        #     `"already_gone"` preserves stopped observation (`ok=True, already_stopped=True`).
        for status_kind, expect_ok in (("failed", False), ("already_gone", True)):
            paths_1d = SimboxPaths(home=tmp_path / f"home-r33-nr-pid-{status_kind}")
            store_1d = (tmp_path / f"store-r33-nr-pid-{status_kind}").resolve()
            store_1d.mkdir()
            fs_1d = real_stat_fs(store_1d)
            assert fs_1d is not None
            vm_1d = f"vm-r33-nr-pid-{status_kind}"
            drv_1d = MacTartVmDriver(paths=paths_1d, tart_home=store_1d, poll_interval=0.005)
            tok_1d = f"4444555566667777888899990000{'aaaa' if expect_ok else 'bbbb'}"
            key_1d = mac_tart_vm._sla_reservation_key(str(store_1d), vm_1d, store_fs_id=fs_1d)
            with drv_1d._sla_lock():
                drv_1d._save_sla_ledger(
                    {
                        key_1d: {
                            "tart_home": str(store_1d),
                            "vm_name": vm_1d,
                            "pid": os.getpid(),
                            "token": tok_1d,
                            "prior_state": "stopped",
                            "acquired_at": now_s - 5.0,
                            "expires_at": now_s + 300.0,
                            "store_dev": fs_1d[0],
                            "store_ino": fs_1d[1],
                            "child_pid": 998877,
                            "cleanup_retry_needed": True,
                        }
                    },
                    known_stores=[str(store_1d)],
                )
            list_calls_1d = 0

            def _run_1d(
                argv: list[str], target_vm: str = vm_1d, **_kw: Any
            ) -> subprocess.CompletedProcess[str]:
                nonlocal list_calls_1d
                if argv[1] == "list":
                    list_calls_1d += 1
                    return _completed(
                        argv,
                        stdout=_tart_list_payload(
                            [
                                {
                                    "Source": "local",
                                    "Name": target_vm,
                                    "State": "stopped",
                                    "Running": False,
                                }
                            ]
                        ),
                    )
                raise AssertionError(f"Unexpected cmd: {argv}")

            with monkeypatch.context() as mp:
                mp.setattr(mac_tart_vm, "run_bounded", _run_1d)
                mp.setattr(
                    drv_1d,
                    "_terminate_verified_child_pid_checked",
                    lambda *_a, s=status_kind, **_kw: s,
                )
                res_1d = drv_1d.stop_device(vm_1d)
            assert res_1d.ok is expect_ok
            assert list_calls_1d == 2
            if expect_ok:
                assert res_1d.data["already_stopped"] is True
            else:
                assert res_1d.data["state"] == "unknown"

        # 2. CR R33 #3: Authorized `invoking` retry whose `dispatch` write replaces the marker and
        #    fails during directory sync MUST restore the prior `invoking` marker so a subsequent
        #    authorized retry still dispatches; if the write fails BEFORE replacement, the prior
        #    `invoking` marker remains untouched!
        paths_2 = SimboxPaths(home=tmp_path / "home-r33-dispatch-rollback")
        store_2 = (tmp_path / "store-r33-dispatch-rollback").resolve()
        store_2.mkdir()
        vm_2 = "vm-r33-dispatch-restore"
        drv_2 = MacTartVmDriver(paths=paths_2, tart_home=store_2, poll_interval=0.005)
        marker_2 = drv_2._write_vm_suspend_pending(
            store_2, vm_2, state="invoking", attempt_id="prior-inv-attempt-1"
        )
        suspend_calls_2 = 0
        vm_2_suspended = False

        def _run_2(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal suspend_calls_2, vm_2_suspended
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": vm_2,
                                "State": "suspended" if vm_2_suspended else "running",
                                "Running": not vm_2_suspended,
                            }
                        ]
                    ),
                )
            if argv[1] == "suspend":
                suspend_calls_2 += 1
                vm_2_suspended = True
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        # 2a. Replace succeeds, THEN dir sync fails ONCE -> restores prior `invoking`!
        real_fsync_dir = mac_tart_vm._fsync_dir_strict
        dir_sync_calls = 0

        def _fail_first_dir_sync(directory: Path) -> None:
            nonlocal dir_sync_calls
            if directory == marker_2.parent:
                dir_sync_calls += 1
                if dir_sync_calls == 1:
                    # CR R34 outside-diff #4: prove `dispatch` actually replaced `invoking` on
                    # disk BEFORE injecting the directory-sync failure so restoration is exercised!
                    pre_sync_doc = json.loads(marker_2.read_text(encoding="utf-8"))
                    assert pre_sync_doc["state"] == "dispatch"
                    assert pre_sync_doc["attempt_id"] != "prior-inv-attempt-1"
                    raise OSError(errno.EIO, "first dir sync EIO after dispatch replace")
            real_fsync_dir(directory)

        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm, "run_bounded", _run_2)
            mp.setattr(mac_tart_vm, "_fsync_dir_strict", _fail_first_dir_sync)
            with pytest.raises(FabricError, match="first dir sync EIO"):
                drv_2.suspend_device(vm_2, timeout=5.0, allow_resend_unconfirmed=True)
        assert suspend_calls_2 == 0
        restored_doc = json.loads(marker_2.read_text(encoding="utf-8"))
        assert restored_doc["state"] == "invoking"
        assert restored_doc["attempt_id"] == "prior-inv-attempt-1"

        # 2b. Atomic write fails BEFORE replacing `marker_2` -> leaves prior `invoking` untouched!
        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm, "run_bounded", _run_2)
            mp.setattr(
                mac_tart_vm,
                "atomic_write_bytes",
                lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno.ENOSPC, "enospc pre")),
            )
            with pytest.raises(FabricError, match="enospc pre"):
                drv_2.suspend_device(vm_2, timeout=5.0, allow_resend_unconfirmed=True)
        assert suspend_calls_2 == 0
        untouched_doc = json.loads(marker_2.read_text(encoding="utf-8"))
        assert untouched_doc["state"] == "invoking"
        assert untouched_doc["attempt_id"] == "prior-inv-attempt-1"

        # Once I/O recovers, another authorized retry sees `invoking` and dispatches cleanly!
        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm, "run_bounded", _run_2)
            ok_2 = drv_2.suspend_device(vm_2, timeout=5.0, allow_resend_unconfirmed=True)
        assert ok_2.ok is True
        assert suspend_calls_2 == 1
        assert not marker_2.exists()

    def test_round34_signal_downgrade_readback_and_store_error_recovery_invalidation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R34 outside-diff #1 & #2:
        1. Signal-termination downgrade failure reads back the marker under lock to report visible
           state (`invoking`, `dispatch`, or `unknown`) separately from durability
           (`marker_persisted=False`).
        2. When a transient store-verification failure sends recovery through the early termination
           branch, acting on a live child invalidates the target's stop observation so
           `stop_device()` returns unconfirmed (`state='unknown'`) even if store I/O recovers
           before housekeeping's final store check."""
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # 1a. Signal termination: `invoking` write replaces `dispatch`, THEN dir sync fails ->
        #     reports `marker_state == "invoking"` AND `marker_persisted is False`!
        paths_1a = SimboxPaths(home=tmp_path / "home-r34-sig-visible")
        store_1a = (tmp_path / "store-r34-sig-visible").resolve()
        store_1a.mkdir()
        vm_1a = "vm-r34-sig-visible"
        drv_1a = MacTartVmDriver(paths=paths_1a, tart_home=store_1a, poll_interval=0.005)
        marker_1a = drv_1a._vm_suspend_pending_path(store_1a, vm_1a)
        real_fsync_dir = mac_tart_vm._fsync_dir_strict
        fail_sync_1a = False

        def _run_1a(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal fail_sync_1a
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [{"Source": "local", "Name": vm_1a, "State": "running", "Running": True}]
                    ),
                )
            if argv[1] == "suspend":
                fail_sync_1a = True
                return _completed(argv, returncode=-signal.SIGTERM, stderr="killed")
            raise AssertionError(f"Unexpected cmd: {argv}")

        def _sync_1a(directory: Path) -> None:
            if fail_sync_1a and directory == marker_1a.parent:
                raise OSError(errno.EIO, "invoking dir sync EIO")
            real_fsync_dir(directory)

        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm, "run_bounded", _run_1a)
            mp.setattr(mac_tart_vm, "_fsync_dir_strict", _sync_1a)
            res_1a = drv_1a.suspend_device(vm_1a, timeout=5.0)
        assert res_1a.ok is False
        assert res_1a.data["marker_state"] == "invoking"
        assert res_1a.data["marker_persisted"] is False
        assert "invoking dir sync EIO" in res_1a.data["marker_persist_error"]
        assert json.loads(marker_1a.read_text(encoding="utf-8"))["state"] == "invoking"

        # 1b. Signal termination: `invoking` atomic write fails BEFORE replacement -> readback
        #     confirms `dispatch` remains intact -> `marker_state == "dispatch"`,
        #     `marker_persisted is False`!
        paths_1b = SimboxPaths(home=tmp_path / "home-r34-sig-dispatch")
        store_1b = (tmp_path / "store-r34-sig-dispatch").resolve()
        store_1b.mkdir()
        vm_1b = "vm-r34-sig-dispatch"
        drv_1b = MacTartVmDriver(paths=paths_1b, tart_home=store_1b, poll_interval=0.005)
        marker_1b = drv_1b._vm_suspend_pending_path(store_1b, vm_1b)
        real_atomic = mac_tart_vm.atomic_write_bytes

        def _run_sig(vm_target: str) -> Callable[..., subprocess.CompletedProcess[str]]:
            def _r(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
                if argv[1] == "list":
                    return _completed(
                        argv,
                        stdout=_tart_list_payload(
                            [
                                {
                                    "Source": "local",
                                    "Name": vm_target,
                                    "State": "running",
                                    "Running": True,
                                }
                            ]
                        ),
                    )
                if argv[1] == "suspend":
                    return _completed(argv, returncode=-signal.SIGTERM, stderr="killed")
                raise AssertionError(f"Unexpected cmd: {argv}")

            return _r

        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm, "run_bounded", _run_sig(vm_1b))
            mp.setattr(
                mac_tart_vm,
                "atomic_write_bytes",
                lambda p, d, mode=0o600: (
                    (_ for _ in ()).throw(OSError(errno.ENOSPC, "invoking enospc"))
                    if p == marker_1b and b'"invoking"' in d
                    else real_atomic(p, d, mode=mode)
                ),
            )
            res_1b = drv_1b.suspend_device(vm_1b, timeout=5.0)
        assert res_1b.ok is False
        assert res_1b.data["marker_state"] == "dispatch"
        assert res_1b.data["marker_persisted"] is False
        assert json.loads(marker_1b.read_text(encoding="utf-8"))["state"] == "dispatch"

        # 1c. Signal termination: `invoking` write fails AND readback fails -> reports
        #     `marker_state == "unknown"` and `marker_persisted is False`!
        paths_1c = SimboxPaths(home=tmp_path / "home-r34-sig-unknown")
        store_1c = (tmp_path / "store-r34-sig-unknown").resolve()
        store_1c.mkdir()
        vm_1c = "vm-r34-sig-unknown"
        drv_1c = MacTartVmDriver(paths=paths_1c, tart_home=store_1c, poll_interval=0.005)
        marker_1c = drv_1c._vm_suspend_pending_path(store_1c, vm_1c)
        real_read_info = drv_1c._read_vm_suspend_pending_info
        fail_readback = False

        def _flaky_read_info(
            th: Path | None, name: str, *, store_fs_id: Any = mac_tart_vm._UNSET_STORE_FS_ID
        ) -> tuple[Any, str | None]:
            if fail_readback:
                return ("error", None)
            return real_read_info(th, name, store_fs_id=store_fs_id)

        def _fail_invoking_and_readback(p: Path, d: bytes, *, mode: int = 0o600) -> None:
            nonlocal fail_readback
            if p == marker_1c and b'"invoking"' in d:
                fail_readback = True
                raise OSError(errno.EIO, "invoking write EIO")
            real_atomic(p, d, mode=mode)

        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm, "run_bounded", _run_sig(vm_1c))
            mp.setattr(mac_tart_vm, "atomic_write_bytes", _fail_invoking_and_readback)
            mp.setattr(drv_1c, "_read_vm_suspend_pending_info", _flaky_read_info)
            res_1c = drv_1c.suspend_device(vm_1c, timeout=5.0)
        assert res_1c.ok is False
        assert res_1c.data["marker_state"] == "unknown"
        assert res_1c.data["marker_persisted"] is False

        # 1d. CR R35 nitpick #2: Signal termination where `invoking` write fails AND readback
        #     returns a readable `invoking` marker belonging to a DIFFERENT `attempt_id` -> MUST
        #     report `marker_state == "unknown"` and `marker_persisted is False`!
        paths_1d = SimboxPaths(home=tmp_path / "home-r35-sig-other-attempt")
        store_1d = (tmp_path / "store-r35-sig-other-attempt").resolve()
        store_1d.mkdir()
        vm_1d = "vm-r35-sig-other-attempt"
        drv_1d = MacTartVmDriver(paths=paths_1d, tart_home=store_1d, poll_interval=0.005)
        marker_1d = drv_1d._vm_suspend_pending_path(store_1d, vm_1d)
        real_read_1d = drv_1d._read_vm_suspend_pending_info
        return_other_attempt = False

        def _other_attempt_readback(
            th: Path | None, name: str, *, store_fs_id: Any = mac_tart_vm._UNSET_STORE_FS_ID
        ) -> tuple[Any, str | None]:
            if return_other_attempt:
                return ("invoking", "other-attempt-id-r35")
            return real_read_1d(th, name, store_fs_id=store_fs_id)

        def _fail_invoking_other(p: Path, d: bytes, *, mode: int = 0o600) -> None:
            nonlocal return_other_attempt
            if p == marker_1d and b'"invoking"' in d:
                return_other_attempt = True
                raise OSError(errno.EIO, "invoking write EIO")
            real_atomic(p, d, mode=mode)

        with monkeypatch.context() as mp:
            mp.setattr(mac_tart_vm, "run_bounded", _run_sig(vm_1d))
            mp.setattr(mac_tart_vm, "atomic_write_bytes", _fail_invoking_other)
            mp.setattr(drv_1d, "_read_vm_suspend_pending_info", _other_attempt_readback)
            res_1d = drv_1d.suspend_device(vm_1d, timeout=5.0)
        assert res_1d.ok is False
        assert res_1d.data["marker_state"] == "unknown"
        assert res_1d.data["marker_persisted"] is False

        # 2. CR R34 outside-diff #2: Transient store check error sends recovery into early
        #    termination branch with a live `proc` whose termination fails -> invalidates stop
        #    observation so `stop_device()` returns `ok=False, state="unknown"` even after store
        #    checks recover!
        paths_2 = SimboxPaths(home=tmp_path / "home-r34-store-err-inv")
        store_2 = (tmp_path / "store-r34-store-err-inv").resolve()
        store_2.mkdir()
        fs_2 = mac_tart_vm._stat_store_fs_identity(store_2)
        assert fs_2 is not None
        vm_2 = "vm-r34-store-err-inv"
        drv_2 = MacTartVmDriver(paths=paths_2, tart_home=store_2, poll_interval=0.005)
        tok_2 = "55556666777788889999aaaabbbbcccc"
        now_s = time.time()
        key_2 = mac_tart_vm._sla_reservation_key(str(store_2), vm_2, store_fs_id=fs_2)
        with drv_2._sla_lock():
            drv_2._save_sla_ledger(
                {
                    key_2: {
                        "tart_home": str(store_2),
                        "vm_name": vm_2,
                        "pid": os.getpid(),
                        "token": tok_2,
                        "prior_state": "stopped",
                        "acquired_at": now_s - 5.0,
                        "expires_at": now_s + 300.0,
                        "store_dev": fs_2[0],
                        "store_ino": fs_2[1],
                        "cleanup_retry_needed": True,
                    }
                },
                known_stores=[str(store_2)],
            )
        live_proc_2 = _FakePopen(["tart", "run", vm_2])
        drv_2._record_pending_failed_cleanup(
            tok_2,
            vm_name=vm_2,
            tart_home=store_2,
            store_fs_id=fs_2,
            prior_state="stopped",
            proc=live_proc_2,
            tart_bin="/opt/homebrew/bin/tart",
        )
        real_verify = drv_2._verify_admitted_store_available
        verify_calls = 0
        term_calls = 0

        def _transient_store_fail(th: Path, expected_fs_id: tuple[int, int] | None) -> None:
            nonlocal verify_calls
            verify_calls += 1
            # 1st call: initial stop_device post-list verify (succeeds)
            # 2nd call: inside `_execute_fenced_recovery_cleanup` -> transient failure!
            # 3rd call: `_run_stop_housekeeping` final store check -> succeeds!
            if verify_calls == 2:
                raise mac_tart_vm._TartBootFailure("transient store EIO during recovery")
            real_verify(th, expected_fs_id)

        def _fail_term(*_a: Any, **_kw: Any) -> bool:
            nonlocal term_calls
            term_calls += 1
            return False

        with monkeypatch.context() as mp:
            mp.setattr(
                mac_tart_vm,
                "run_bounded",
                lambda argv, **_kw: _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [{"Source": "local", "Name": vm_2, "State": "stopped", "Running": False}]
                    ),
                ),
            )
            mp.setattr(drv_2, "_verify_admitted_store_available", _transient_store_fail)
            mp.setattr(drv_2, "_terminate_spawned_proc", _fail_term)
            res_2 = drv_2.stop_device(vm_2)
        assert verify_calls == 3
        assert term_calls == 1
        assert res_2.ok is False
        assert res_2.data["state"] == "unknown"
        assert res_2.data["lifecycle_transition"] == "unknown"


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


@pytest.mark.parametrize(
    "bad",
    [
        None,
        {},
        {"Name": "", "Running": True},
        {"Name": "live", "Running": True},
        {"Name": "other"},
        {"Name": "other", "State": "busy"},
        {"Name": "other", "Running": "false"},
        {"Name": "other", "State": "running", "Running": False},
        {"Name": "other", "State": "stopped", "Running": True},
    ],
)
def test_uncertain_inventory_rejects_admission(
    bad: object, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path))
    monkeypatch.setattr(driver, "_require_binary", lambda *_a, **_kw: "/bin/tart")
    inventory = [{"Name": "live", "Running": True}, {"Name": "target", "Running": False}, bad]
    monkeypatch.setattr(
        driver, "_run_tool", lambda argv, **_kw: _completed(argv, stdout=json.dumps(inventory))
    )
    monkeypatch.setattr(
        driver, "_spawn_tart_run", lambda **_kw: pytest.fail("unsafe SLA admission")
    )
    with pytest.raises(FabricError, match="inventory"):
        driver.boot_device("target")


def test_tart_stop_rechecks_boot_store_and_instance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, second = tmp_path / "store-a", tmp_path / "store-b"
    _write_fake_tart_vm_config(first, "ci", ecid="one")
    _write_fake_tart_vm_config(second, "ci", ecid="two")
    monkeypatch.setenv("TART_HOME", str(first))
    driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
    monkeypatch.setattr(driver, "_require_binary", lambda *_a, **_kw: "/bin/tart")
    calls: list[str] = []

    def run(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        calls.append(argv[1])
        assert kw["tart_home"] == first
        running = "stop" not in calls
        return _completed(argv, stdout=json.dumps([{"Name": "ci", "Running": running}]))

    monkeypatch.setattr(driver, "_run_tool", run)
    boot = driver.boot_device("ci")
    pin = boot.data["boot_transition"]["tart_identity"]
    monkeypatch.setenv("TART_HOME", str(second))
    with pytest.raises(FabricError, match="TART_HOME"):
        driver.stop_device("ci", expected_tart_identity=pin)
    monkeypatch.setenv("TART_HOME", str(first))
    _write_fake_tart_vm_config(first, "ci", ecid="changed")
    with pytest.raises(FabricError, match="VM identity"):
        driver.stop_device("ci", expected_tart_identity=pin)
    assert "stop" not in calls
    _write_fake_tart_vm_config(first, "ci", ecid="one")
    assert driver.stop_device("ci", expected_tart_identity=pin).ok
    assert calls.count("stop") == 1
