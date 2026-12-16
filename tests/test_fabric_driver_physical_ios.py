"""Host-isolated unit and integration tests for PhysicalIosDriver."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from simbox.errors import FabricError
from simbox.fabric.drivers import physical_ios
from simbox.fabric.drivers.physical_ios import (
    PHYSICAL_IOS_SUPPORTED_STEPS,
    PhysicalIosDriver,
    parse_devicectl_devices_json,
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
from simbox.fabric.protocol import DriverRegistry, SimboxDriver, reconcile_boot_ownership
from simbox.fabric.router import PolicyRouter, runtime_matches
from simbox.fabric.topology import apply_topology, load_topology_state, teardown_topology
from simbox.paths import SimboxPaths

_COREDEVICE_IPHONE_ID = "11111111-2222-3333-4444-555555555555"
_COREDEVICE_IPAD_ID = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
_COREDEVICE_WATCH_ID = "22222222-3333-4444-5555-666666666666"
_COREDEVICE_TV_ID = "33333333-4444-5555-6666-777777777777"
_COREDEVICE_VISION_ID = "44444444-5555-6666-7777-888888888888"
_COREDEVICE_UNPAIRED_ID = "55555555-6666-7777-8888-999999999999"
_COREDEVICE_DISCONNECTED_ID = "66666666-7777-8888-9999-AAAAAAAAAAAA"

_UDID_IPHONE = "00008140-001A2B3C4D5E001E"
_UDID_IPAD = "00008122-0011223344556677"
_UDID_WATCH = "00008310-0099887766554433"
_UDID_UNPAIRED = "00008140-00DEADBEEF000001"
_UDID_DISCONNECTED = "00008140-00DEADBEEF000002"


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
    cpu_brand: str = "Apple M3 Pro",
    mem_bytes: int | None = 32 * 1024**3,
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


def _make_device_entry(
    *,
    identifier: str = _COREDEVICE_IPHONE_ID,
    udid: str = _UDID_IPHONE,
    name: str = "Lab iPhone 16 Pro",
    os_version: str = "18.3",
    platform: str | None = "iOS",
    device_platform: str | None = None,
    device_type: str = "iPhone",
    marketing_name: str = "iPhone 16 Pro",
    product_type: str = "iPhone17,1",
    pairing_state: str | None = "paired",
    tunnel_state: str | None = "connected",
    transport_type: str | None = "wired",
    cpu_name: str = "arm64e",
) -> dict[str, Any]:
    conn: dict[str, Any] = {}
    if pairing_state is not None:
        conn["pairingState"] = pairing_state
    if tunnel_state is not None:
        conn["tunnelState"] = tunnel_state
    if transport_type is not None:
        conn["transportType"] = transport_type

    hw: dict[str, Any] = {
        "udid": udid,
        "deviceType": device_type,
        "marketingName": marketing_name,
        "productType": product_type,
        "cpuType": {"name": cpu_name},
    }
    if platform is not None:
        hw["platform"] = platform

    dev: dict[str, Any] = {
        "name": name,
        "osVersionNumber": os_version,
    }
    if device_platform is not None:
        dev["platform"] = device_platform

    return {
        "identifier": identifier,
        "hardwareProperties": hw,
        "deviceProperties": dev,
        "connectionProperties": conn,
    }


def _devicectl_list_envelope(
    devices: list[dict[str, Any]],
    *,
    outcome: str = "success",
    error: Any = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "info": {"outcome": outcome, "jsonVersion": 2},
        "result": {"devices": devices},
    }
    if error is not None:
        payload["error"] = error
    return payload


def _extract_json_output_path(argv: list[str]) -> Path:
    idx = argv.index("--json-output")
    return Path(argv[idx + 1])


def _setup_genuine_darwin(
    monkeypatch: pytest.MonkeyPatch,
    *,
    arch: str = "arm64",
    cpu_count: int = 12,
    which_map: dict[str, str] | None = None,
) -> None:
    resolved_which = (
        {"xcrun": "/usr/bin/xcrun", "sysctl": "/usr/sbin/sysctl"}
        if which_map is None
        else which_map
    )
    monkeypatch.setattr("sys.platform", "darwin")
    monkeypatch.setattr("platform.machine", lambda: arch)
    monkeypatch.setattr("os.cpu_count", lambda: cpu_count)
    monkeypatch.setattr("shutil.which", lambda name: resolved_which.get(name))


# ---------------------------------------------------------------------------
# Protocol, Properties & Validation
# ---------------------------------------------------------------------------


class TestProtocolAndInit:
    def test_protocol_conformance_and_defaults(self) -> None:
        driver = PhysicalIosDriver()
        assert isinstance(driver, SimboxDriver)
        assert driver.node_id == "local-physical-ios"
        assert driver.backend is BackendKind.PHYSICAL_IOS
        assert driver.provenance is HardwareProvenance.EXTERNAL_PROVIDER
        assert driver.last_boot_transition is None

        registry = DriverRegistry()
        registry.register(driver)
        assert registry.get(BackendKind.PHYSICAL_IOS) is driver

    @pytest.mark.parametrize("bad_timeout", [True, False, 0, -1.0, float("nan"), float("inf")])
    def test_init_rejects_invalid_timeout(self, bad_timeout: Any) -> None:
        with pytest.raises(FabricError):
            PhysicalIosDriver(devicectl_timeout=bad_timeout)

    def test_init_rejects_oversized_int_timeout_without_str_overflow(self) -> None:
        with pytest.raises(FabricError):
            PhysicalIosDriver(devicectl_timeout=10**5000)

    def test_init_rejects_invalid_node_id_and_paths(self) -> None:
        with pytest.raises(FabricError):
            PhysicalIosDriver(node_id="--evil")
        with pytest.raises(FabricError):
            PhysicalIosDriver(paths="not-paths")  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Parser Tests
# ---------------------------------------------------------------------------


class TestParseDevicectlDevicesJson:
    def test_parses_platforms_transports_and_readiness_states(self) -> None:
        raw = json.dumps(
            _devicectl_list_envelope(
                [
                    _make_device_entry(
                        identifier=_COREDEVICE_VISION_ID,
                        udid="00008112-VISION",
                        name="Lab Vision Pro",
                        os_version="2.3",
                        platform="xrOS",
                        device_type="RealityDevice",
                        pairing_state="paired",
                        tunnel_state="connected",
                        transport_type="localNetwork",
                    ),
                    _make_device_entry(
                        identifier=_COREDEVICE_IPHONE_ID,
                        udid=_UDID_IPHONE,
                        name="Lab iPhone",
                        os_version="18.3",
                        platform="iOS",
                        pairing_state="paired",
                        tunnel_state="connected",
                        transport_type="wired",
                        cpu_name="arm64e",
                    ),
                    _make_device_entry(
                        identifier=_COREDEVICE_IPAD_ID,
                        udid=_UDID_IPAD,
                        name="Lab iPad",
                        os_version="18.3",
                        platform=None,
                        device_platform="iPadOS",
                        device_type="iPad",
                        pairing_state="paired",
                        tunnel_state="available",
                        transport_type="localNetwork",
                        cpu_name="arm64",
                    ),
                    _make_device_entry(
                        identifier=_COREDEVICE_WATCH_ID,
                        udid=_UDID_WATCH,
                        name="Lab Watch",
                        os_version="11.2",
                        platform="watchOS",
                        device_type="Apple Watch",
                        pairing_state="paired",
                        tunnel_state=None,
                        transport_type="wired",
                    ),
                    _make_device_entry(
                        identifier=_COREDEVICE_TV_ID,
                        udid="00008110-APPLETV",
                        name="Lab Apple TV",
                        os_version="18.2",
                        platform="tvOS",
                        device_type="Apple TV",
                        pairing_state="paired",
                        tunnel_state="connected",
                        transport_type="localNetwork",
                    ),
                    _make_device_entry(
                        identifier=_COREDEVICE_UNPAIRED_ID,
                        udid=_UDID_UNPAIRED,
                        name="Unpaired iPhone",
                        os_version="18.3",
                        platform="iOS",
                        pairing_state="unpaired",
                        tunnel_state="connected",
                        transport_type="wired",
                    ),
                    _make_device_entry(
                        identifier=_COREDEVICE_DISCONNECTED_ID,
                        udid=_UDID_DISCONNECTED,
                        name="Disconnected iPhone",
                        os_version="18.3",
                        platform="iOS",
                        pairing_state="paired",
                        tunnel_state="disconnected",
                        transport_type="wired",
                    ),
                    _make_device_entry(
                        identifier="77777777-8888-9999-AAAA-BBBBBBBBBBBB",
                        udid="00008140-UNAVAIL",
                        name="Unavailable iPhone",
                        os_version="18.3",
                        platform="iOS",
                        pairing_state="paired",
                        tunnel_state="unavailable",
                        transport_type="localNetwork",
                    ),
                    _make_device_entry(
                        identifier="88888888-9999-AAAA-BBBB-CCCCCCCCCCCC",
                        udid="00008140-NOTRANSPORT",
                        name="NoTransport iPhone",
                        os_version="18.3",
                        platform="iOS",
                        pairing_state="paired",
                        tunnel_state=None,
                        transport_type=None,
                    ),
                    # Unsafe identifier skipped defensively
                    _make_device_entry(identifier="--option-injection", name="Evil"),
                ]
            )
        )
        devices = parse_devicectl_devices_json(raw)
        by_id = {d["device_id"]: d for d in devices}
        assert "--option-injection" not in by_id
        assert len(devices) == 9

        iphone = by_id[_COREDEVICE_IPHONE_ID]
        assert iphone["platform"] == "ios"
        assert iphone["runtime"] == "iOS-18.3"
        assert iphone["state"] == "connected"
        assert iphone["transport"] == "usb"
        assert iphone["arch"] == "arm64e"
        assert iphone["udid"] == _UDID_IPHONE

        ipad = by_id[_COREDEVICE_IPAD_ID]
        assert ipad["platform"] == "ipados"
        assert ipad["runtime"] == "iPadOS-18.3"
        assert ipad["state"] == "available"
        assert ipad["transport"] == "wifi"

        watch = by_id[_COREDEVICE_WATCH_ID]
        assert watch["platform"] == "watchos"
        assert watch["runtime"] == "watchOS-11.2"
        assert watch["state"] == "available"
        assert watch["transport"] == "usb"

        tv = by_id[_COREDEVICE_TV_ID]
        assert tv["platform"] == "tvos"
        assert tv["runtime"] == "tvOS-18.2"
        assert tv["state"] == "connected"

        vision = by_id[_COREDEVICE_VISION_ID]
        assert vision["platform"] == "visionos"
        assert vision["runtime"] == "visionOS-2.3"
        assert vision["state"] == "connected"

        assert by_id[_COREDEVICE_UNPAIRED_ID]["state"] == "unpaired"
        assert by_id[_COREDEVICE_DISCONNECTED_ID]["state"] == "disconnected"
        assert by_id["77777777-8888-9999-AAAA-BBBBBBBBBBBB"]["state"] == "disconnected"
        assert by_id["88888888-9999-AAAA-BBBB-CCCCCCCCCCCC"]["state"] == "disconnected"

        # Runtime tokens match router.py syntax cleanly.
        assert runtime_matches("iOS 18.3", [iphone["runtime"]], platform="ios")
        assert runtime_matches("18.3", [iphone["runtime"]], platform="ios")
        assert runtime_matches("iPadOS-18.3", [ipad["runtime"]], platform="ipados")
        assert runtime_matches("visionOS 2.3", [vision["runtime"]], platform="visionos")

    @pytest.mark.parametrize(
        ("tunnel_state", "transport_type", "expected_state"),
        [
            ("connected", "wired", "connected"),
            ("available", "localNetwork", "available"),
            (None, "wired", "available"),
            (None, "localNetwork", "available"),
            (None, None, "disconnected"),
            ("disconnected", "wired", "disconnected"),
            ("unavailable", "localNetwork", "disconnected"),
            # Unrecognized non-empty / non-null tunnelState values MUST fail closed.
            ("connecting", "wired", "disconnected"),
            ("initializing", "localNetwork", "disconnected"),
            ("failed", "wired", "disconnected"),
            ("unknown", "wired", "disconnected"),
            ("unknown", "localNetwork", "disconnected"),
            ("", "wired", "disconnected"),
            ("   ", "wired", "disconnected"),
        ],
    )
    def test_unrecognized_tunnel_states_fail_closed(
        self,
        tunnel_state: str | None,
        transport_type: str | None,
        expected_state: str,
    ) -> None:
        raw = json.dumps(
            _devicectl_list_envelope(
                [
                    _make_device_entry(
                        pairing_state="paired",
                        tunnel_state=tunnel_state,
                        transport_type=transport_type,
                    )
                ]
            )
        )
        devices = parse_devicectl_devices_json(raw)
        assert len(devices) == 1
        assert devices[0]["state"] == expected_state

    def test_ipad_with_generic_ios_platform_normalizes_to_ipados(self) -> None:
        """CodeRabbit R2: iPad reporting generic platform='iOS' normalizes to 'ipados'."""
        raw = json.dumps(
            _devicectl_list_envelope(
                [
                    _make_device_entry(
                        identifier=_COREDEVICE_IPAD_ID,
                        udid=_UDID_IPAD,
                        name="Lab iPad Pro",
                        os_version="18.3",
                        platform="iOS",
                        device_type="iPad",
                        marketing_name="iPad Pro",
                        product_type="iPad16,3",
                    ),
                    _make_device_entry(
                        identifier=_COREDEVICE_WATCH_ID,
                        udid=_UDID_WATCH,
                        name="iPad Without DeviceType",
                        os_version="18.3",
                        platform="iOS",
                        device_type="",
                        marketing_name="iPad Air",
                        product_type="iPad14,8",
                    ),
                    # iPhone named "iPad" MUST stay ios because hardware deviceType is iPhone.
                    _make_device_entry(
                        identifier=_COREDEVICE_IPHONE_ID,
                        udid=_UDID_IPHONE,
                        name="iPad",
                        os_version="18.3",
                        platform="iOS",
                        device_type="iPhone",
                        marketing_name="iPhone 16 Pro",
                        product_type="iPhone17,1",
                    ),
                ]
            )
        )
        by_id = {d["device_id"]: d for d in parse_devicectl_devices_json(raw)}
        assert by_id[_COREDEVICE_IPAD_ID]["platform"] == "ipados"
        assert by_id[_COREDEVICE_IPAD_ID]["runtime"] == "iPadOS-18.3"
        assert by_id[_COREDEVICE_WATCH_ID]["platform"] == "ipados"
        assert by_id[_COREDEVICE_WATCH_ID]["runtime"] == "iPadOS-18.3"
        assert by_id[_COREDEVICE_IPHONE_ID]["platform"] == "ios"
        assert by_id[_COREDEVICE_IPHONE_ID]["runtime"] == "iOS-18.3"

    @pytest.mark.parametrize(
        "raw",
        [
            "",
            "   ",
            "{not valid json",
            '{"info": {"outcome": "success"}, "result": {"devices": [NaN]}}',
            '["not-an-object"]',
            '{"result": {"devices": []}}',
            '{"info": {"outcome": "failure"}, "error": {"localizedDescription": "locked"}}',
            '{"info": {"outcome": "success"}, "result": {}}',
            '{"info": {"outcome": "success"}, "result": {"devices": {}}}',
        ],
    )
    def test_rejects_malformed_or_failed_payloads(self, raw: str) -> None:
        with pytest.raises(FabricError):
            parse_devicectl_devices_json(raw)


# ---------------------------------------------------------------------------
# probe_capabilities & Provenance / Deadline Gate
# ---------------------------------------------------------------------------


class TestProbeCapabilities:
    def test_non_darwin_returns_unsupported_with_zero_subprocesses(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[list[str]] = []

        def _forbid_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            raise AssertionError("No subprocess may run on non-Darwin hosts")

        monkeypatch.setattr("sys.platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr(physical_ios, "run_bounded", _forbid_run)

        manifest = PhysicalIosDriver().probe_capabilities(
            node_id="phys-linux",
            labels=("ci",),
            deadline=time.monotonic() + 30.0,
        )
        assert calls == []
        assert manifest.node_id == "phys-linux"
        assert manifest.backend is BackendKind.PHYSICAL_IOS
        assert manifest.status is NodeStatus.UNSUPPORTED
        assert manifest.supported_platforms == ()
        assert manifest.supported_runtimes == ()
        assert manifest.supported_steps == ()
        assert "ci" in manifest.labels
        assert "apple-hardware" not in manifest.labels
        assert manifest.warnings

    @pytest.mark.parametrize(
        ("hv_vmm", "hw_model", "cpu_brand", "expected_prov"),
        [
            ("1", "MacPro7,1", "Common KVM processor", HardwareProvenance.LINUX_KVM),
            ("1", "VMware20,1", "Intel(R) Core(TM) i9", HardwareProvenance.EXTERNAL_PROVIDER),
            ("0", "MacPro7,1", "AMD Ryzen 9 7950X", HardwareProvenance.EXTERNAL_PROVIDER),
            ("0", "Hackintosh1,1", "Intel(R) Core(TM) i9", HardwareProvenance.EXTERNAL_PROVIDER),
        ],
    )
    def test_non_apple_darwin_fails_closed_without_running_devicectl(
        self,
        monkeypatch: pytest.MonkeyPatch,
        hv_vmm: str,
        hw_model: str,
        cpu_brand: str,
        expected_prov: HardwareProvenance,
    ) -> None:
        seen_cmds: list[list[str]] = []
        _setup_genuine_darwin(monkeypatch, arch="x86_64")

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            resp = _sysctl_response(
                argv,
                hv_vmm_present=hv_vmm,
                hw_model=hw_model,
                cpu_brand=cpu_brand,
            )
            if resp is not None:
                return resp
            raise AssertionError(f"devicectl MUST NOT run on non-Apple Darwin: {argv}")

        monkeypatch.setattr(physical_ios, "run_bounded", _fake_run)

        manifest = PhysicalIosDriver().probe_capabilities(labels=("lab",))
        assert manifest.status is NodeStatus.UNSUPPORTED
        assert manifest.provenance is expected_prov
        assert manifest.supported_steps == ()
        assert manifest.supported_platforms == ()
        assert manifest.supported_runtimes == ()
        assert "apple-hardware" not in manifest.labels
        assert "lab" in manifest.labels
        assert any("Genuine Apple hardware could not be verified" in w for w in manifest.warnings)
        assert not any("devicectl" in cmd for cmd in seen_cmds)

    @pytest.mark.parametrize(
        ("arch", "hv_vmm", "hw_model", "cpu_brand"),
        [
            ("arm64", "0", "Mac15,6", "Apple M3 Pro"),
            ("x86_64", "0", "MacBookPro16,1", "Intel(R) Core(TM) i9-9880H CPU @ 2.30GHz"),
            ("arm64", "1", "VirtualMac2,1", "Apple M3"),
        ],
    )
    def test_genuine_apple_darwin_variants_pass_provenance_gate(
        self,
        monkeypatch: pytest.MonkeyPatch,
        arch: str,
        hv_vmm: str,
        hw_model: str,
        cpu_brand: str,
    ) -> None:
        _setup_genuine_darwin(monkeypatch, arch=arch)

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            resp = _sysctl_response(
                argv,
                hv_vmm_present=hv_vmm,
                hw_model=hw_model,
                cpu_brand=cpu_brand,
                mem_bytes=24 * 1024**3,
            )
            if resp is not None:
                return resp
            out_path = _extract_json_output_path(argv)
            out_path.write_text(
                json.dumps(_devicectl_list_envelope([_make_device_entry()])),
                encoding="utf-8",
            )
            return _completed(argv)

        monkeypatch.setattr(physical_ios, "run_bounded", _fake_run)

        driver = PhysicalIosDriver()
        manifest = driver.probe_capabilities()
        assert manifest.status is NodeStatus.READY
        assert manifest.provenance is HardwareProvenance.PHYSICAL_DEVICE
        assert driver.provenance is HardwareProvenance.PHYSICAL_DEVICE
        assert manifest.memory_gb == 24.0
        assert "apple-hardware" in manifest.labels

    def test_darwin_memory_probe_distinguishes_real_1gib_from_failed_or_oversized(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Cross-module synergy: probe_darwin_memory_gb_checked distinguishes 1.0 GiB vs failure."""
        _setup_genuine_darwin(monkeypatch, arch="arm64")

        # 1. Genuine 1.0 GiB measurement -> memory_gb == 1.0 and zero warnings.
        def _fake_1gib(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            resp = _sysctl_response(argv, mem_bytes=1024**3)
            if resp is not None:
                return resp
            out_path = _extract_json_output_path(argv)
            out_path.write_text(
                json.dumps(_devicectl_list_envelope([_make_device_entry()])),
                encoding="utf-8",
            )
            return _completed(argv)

        monkeypatch.setattr(physical_ios, "run_bounded", _fake_1gib)
        manifest_1gib = PhysicalIosDriver().probe_capabilities()
        assert manifest_1gib.status is NodeStatus.READY
        assert manifest_1gib.memory_gb == 1.0
        assert manifest_1gib.warnings == ()

        # 2. Failed hw.memsize probe -> memory_gb == 0.0 and explicit warning emitted.
        def _fake_mem_fail(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            if argv == ["/usr/sbin/sysctl", "-n", "hw.memsize"]:
                return _completed(argv, returncode=1, stderr="sysctl failed")
            resp = _sysctl_response(argv, mem_bytes=None)
            if resp is not None:
                return resp
            out_path = _extract_json_output_path(argv)
            out_path.write_text(
                json.dumps(_devicectl_list_envelope([_make_device_entry()])),
                encoding="utf-8",
            )
            return _completed(argv)

        monkeypatch.setattr(physical_ios, "run_bounded", _fake_mem_fail)
        manifest_failed = PhysicalIosDriver().probe_capabilities()
        assert manifest_failed.status is NodeStatus.READY
        assert manifest_failed.memory_gb == 0.0
        assert any("hw.memsize" in w for w in manifest_failed.warnings)

        # 3. Oversized (> 64-bit) hw.memsize -> memory_gb == 0.0 and explicit warning emitted.
        def _fake_mem_oversized(
            argv: list[str], **_kwargs: Any
        ) -> subprocess.CompletedProcess[str]:
            if argv == ["/usr/sbin/sysctl", "-n", "hw.memsize"]:
                return _completed(argv, stdout=f"{1 << 64}\n")
            resp = _sysctl_response(argv, mem_bytes=None)
            if resp is not None:
                return resp
            out_path = _extract_json_output_path(argv)
            out_path.write_text(
                json.dumps(_devicectl_list_envelope([_make_device_entry()])),
                encoding="utf-8",
            )
            return _completed(argv)

        monkeypatch.setattr(physical_ios, "run_bounded", _fake_mem_oversized)
        manifest_oversized = PhysicalIosDriver().probe_capabilities()
        assert manifest_oversized.status is NodeStatus.READY
        assert manifest_oversized.memory_gb == 0.0
        assert any("hw.memsize" in w for w in manifest_oversized.warnings)

    def test_darwin_missing_xcrun_returns_unsupported(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _setup_genuine_darwin(monkeypatch, which_map={"sysctl": "/usr/sbin/sysctl"})

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            resp = _sysctl_response(argv, mem_bytes=64 * 1024**3)
            if resp is not None:
                return resp
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(physical_ios, "run_bounded", _fake_run)

        manifest = PhysicalIosDriver().probe_capabilities()
        assert manifest.status is NodeStatus.UNSUPPORTED
        assert manifest.provenance is HardwareProvenance.PHYSICAL_DEVICE
        assert manifest.memory_gb == 64.0
        assert manifest.supported_steps == ()
        assert any("xcrun" in w for w in manifest.warnings)

    def test_darwin_ready_usb_and_wifi_devices_and_private_tmp_cleanup(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _setup_genuine_darwin(monkeypatch, arch="arm64", cpu_count=16)
        observed_tmp_dirs: list[Path] = []
        observed_lc_all: list[str | None] = []

        devices = [
            _make_device_entry(
                identifier=_COREDEVICE_IPHONE_ID,
                udid=_UDID_IPHONE,
                name="USB iPhone",
                os_version="27.2",
                platform="iOS",
                pairing_state="paired",
                tunnel_state="connected",
                transport_type="wired",
            ),
            _make_device_entry(
                identifier=_COREDEVICE_IPAD_ID,
                udid=_UDID_IPAD,
                name="WiFi iPad",
                os_version="18.3",
                platform="iPadOS",
                pairing_state="paired",
                tunnel_state="available",
                transport_type="localNetwork",
            ),
            # Duplicate runtime on second paired iPhone should be deduplicated
            _make_device_entry(
                identifier="99999999-AAAA-BBBB-CCCC-DDDDDDDDDDDD",
                udid="00008140-DUP",
                name="USB iPhone 2",
                os_version="27.2",
                platform="iOS",
                pairing_state="paired",
                tunnel_state="connected",
                transport_type="wired",
            ),
            # Unpaired watch must NOT advertise watchos or its runtime
            _make_device_entry(
                identifier=_COREDEVICE_WATCH_ID,
                udid=_UDID_WATCH,
                name="Unpaired Watch",
                os_version="11.2",
                platform="watchOS",
                pairing_state="unpaired",
                tunnel_state="connected",
                transport_type="wired",
            ),
        ]

        def _fake_run(
            argv: list[str],
            *,
            env: dict[str, str],
            cwd: str | None,
            timeout: float,
            max_bytes: int,
        ) -> subprocess.CompletedProcess[str]:
            assert cwd is None
            assert timeout > 0
            assert max_bytes > 0
            observed_lc_all.append(env.get("LC_ALL"))
            resp = _sysctl_response(argv, mem_bytes=48 * 1024**3)
            if resp is not None:
                return resp
            assert argv[:5] == ["/usr/bin/xcrun", "devicectl", "list", "devices", "--json-output"]
            out_path = _extract_json_output_path(argv)
            observed_tmp_dirs.append(out_path.parent)
            mode = stat.S_IMODE(os.stat(out_path.parent).st_mode)
            assert mode == 0o700
            out_path.write_text(json.dumps(_devicectl_list_envelope(devices)), encoding="utf-8")
            return _completed(argv)

        monkeypatch.setattr(physical_ios, "run_bounded", _fake_run)

        manifest = PhysicalIosDriver().probe_capabilities(labels=("rack-1",))

        assert manifest.status is NodeStatus.READY
        assert manifest.backend is BackendKind.PHYSICAL_IOS
        assert manifest.provenance is HardwareProvenance.PHYSICAL_DEVICE
        assert manifest.host_os == "darwin"
        assert manifest.host_arch == "arm64"
        assert manifest.cpu_cores == 16
        assert manifest.memory_gb == 48.0
        assert manifest.supported_platforms == ("ios", "ipados")
        assert manifest.supported_runtimes == ("iOS-27.2", "iPadOS-18.3")
        assert manifest.supported_steps == PHYSICAL_IOS_SUPPORTED_STEPS
        assert manifest.supported_steps == (StepKind.BOOT, StepKind.DEV_RUN)

        forbidden_steps = {
            StepKind.VERIFY,
            StepKind.SIGN,
            StepKind.ARCHIVE,
            StepKind.RELEASE,
            StepKind.KMP_LINK,
            StepKind.XCODE_ASSET,
            StepKind.BUILD,
            StepKind.TEST,
            StepKind.XCTEST,
            StepKind.SWEEP,
        }
        assert not (set(manifest.supported_steps) & forbidden_steps)

        assert {
            "local",
            "physical-ios",
            "physical-device",
            "apple-hardware",
            "usb",
            "wifi",
            "rack-1",
        }.issubset(set(manifest.labels))
        assert manifest.warnings == ()
        assert all(lc == "C" for lc in observed_lc_all)
        assert len(observed_tmp_dirs) == 1
        assert not observed_tmp_dirs[0].exists()

    def test_darwin_zero_ready_devices_returns_offline(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _setup_genuine_darwin(monkeypatch)
        devices = [
            _make_device_entry(
                identifier=_COREDEVICE_UNPAIRED_ID,
                pairing_state="unpaired",
                tunnel_state="connected",
            ),
            _make_device_entry(
                identifier=_COREDEVICE_DISCONNECTED_ID,
                pairing_state="paired",
                tunnel_state="disconnected",
            ),
        ]

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            out_path = _extract_json_output_path(argv)
            out_path.write_text(json.dumps(_devicectl_list_envelope(devices)), encoding="utf-8")
            return _completed(argv)

        monkeypatch.setattr(physical_ios, "run_bounded", _fake_run)

        manifest = PhysicalIosDriver().probe_capabilities()
        assert manifest.status is NodeStatus.OFFLINE
        assert manifest.provenance is HardwareProvenance.PHYSICAL_DEVICE
        assert manifest.supported_platforms == ()
        assert manifest.supported_runtimes == ()
        assert manifest.supported_steps == ()
        assert "usb" not in manifest.labels
        assert "wifi" not in manifest.labels
        assert "apple-hardware" in manifest.labels
        assert any("none are paired and reachable" in w for w in manifest.warnings)

    @pytest.mark.parametrize(
        "failure_mode",
        [
            "nonzero_exit",
            "malformed_json",
            "outcome_failure",
            "timeout",
            "symlink_json",
            "oversized_json",
        ],
    )
    def test_darwin_devicectl_failure_returns_degraded_and_cleans_tmp_dir(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        failure_mode: str,
    ) -> None:
        _setup_genuine_darwin(monkeypatch)
        if failure_mode == "oversized_json":
            monkeypatch.setattr(physical_ios, "_MAX_DEVICECTL_JSON_BYTES", 64)
        seen_tmp_dirs: list[Path] = []
        decoy_file = tmp_path / "decoy.json"
        decoy_file.write_text("{}", encoding="utf-8")

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            out_path = _extract_json_output_path(argv)
            seen_tmp_dirs.append(out_path.parent)
            if failure_mode == "nonzero_exit":
                return _completed(argv, returncode=1, stderr="CoreDevice daemon unavailable")
            if failure_mode == "malformed_json":
                out_path.write_text("{broken json", encoding="utf-8")
                return _completed(argv)
            if failure_mode == "outcome_failure":
                out_path.write_text(
                    json.dumps(
                        _devicectl_list_envelope(
                            [],
                            outcome="failure",
                            error={"userInfo": {"NSLocalizedDescription": {"string": "Locked"}}},
                        )
                    ),
                    encoding="utf-8",
                )
                return _completed(argv)
            if failure_mode == "timeout":
                raise subprocess.TimeoutExpired(argv, 5.0)
            if failure_mode == "symlink_json":
                os.symlink(decoy_file, out_path)
                return _completed(argv)
            if failure_mode == "oversized_json":
                out_path.write_text("{" + (" " * 256) + "}", encoding="utf-8")
                return _completed(argv)
            raise AssertionError(failure_mode)

        monkeypatch.setattr(physical_ios, "run_bounded", _fake_run)

        manifest = PhysicalIosDriver().probe_capabilities()
        assert manifest.status is NodeStatus.DEGRADED
        assert manifest.supported_steps == ()
        assert manifest.supported_platforms == ()
        assert manifest.supported_runtimes == ()
        assert manifest.warnings
        assert len(seen_tmp_dirs) == 1
        assert not seen_tmp_dirs[0].exists()

    def test_deadline_propagation_bounds_timeouts_and_stops_when_expired(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _setup_genuine_darwin(monkeypatch)
        observed_timeouts: list[tuple[str, float]] = []

        def _fake_run(
            argv: list[str],
            *,
            timeout: float,
            **_kwargs: Any,
        ) -> subprocess.CompletedProcess[str]:
            observed_timeouts.append((argv[0], timeout))
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            out_path = _extract_json_output_path(argv)
            out_path.write_text(
                json.dumps(_devicectl_list_envelope([_make_device_entry()])),
                encoding="utf-8",
            )
            return _completed(argv)

        monkeypatch.setattr(physical_ios, "run_bounded", _fake_run)

        tight_deadline = time.monotonic() + 1.25
        manifest = PhysicalIosDriver(devicectl_timeout=60.0).probe_capabilities(
            deadline=tight_deadline
        )
        assert manifest.status is NodeStatus.READY
        assert observed_timeouts
        assert all(t <= 1.25 for _, t in observed_timeouts)

        # Expired deadline prevents running devicectl (fails closed before spawning).
        devicectl_called = False

        def _fake_run_expired(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            nonlocal devicectl_called
            if "devicectl" in argv:
                devicectl_called = True
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            raise AssertionError(f"Unexpected cmd on expired deadline: {argv}")

        monkeypatch.setattr(physical_ios, "run_bounded", _fake_run_expired)
        expired_manifest = PhysicalIosDriver().probe_capabilities(deadline=time.monotonic() - 1.0)
        assert expired_manifest.status is NodeStatus.UNSUPPORTED
        assert expired_manifest.supported_steps == ()
        assert devicectl_called is False

        # Deadline expiring AFTER sysctl succeeds returns DEGRADED without spawning devicectl.
        clock_val = 100.0

        def _advancing_monotonic() -> float:
            return clock_val

        def _fake_run_post_sysctl_expiry(
            argv: list[str], **_kwargs: Any
        ) -> subprocess.CompletedProcess[str]:
            nonlocal clock_val, devicectl_called
            if "devicectl" in argv:
                devicectl_called = True
                raise AssertionError("devicectl must not run after deadline expired")
            resp = _sysctl_response(argv)
            if resp is not None:
                if argv[-1] == "hw.memsize":
                    clock_val = 200.0
                return resp
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr("simbox.fabric.darwin_host.time.monotonic", _advancing_monotonic)
        monkeypatch.setattr(
            "simbox.fabric.drivers.physical_ios.time.monotonic", _advancing_monotonic
        )
        monkeypatch.setattr(physical_ios, "run_bounded", _fake_run_post_sysctl_expiry)

        post_expired = PhysicalIosDriver().probe_capabilities(deadline=150.0)
        assert post_expired.status is NodeStatus.DEGRADED
        assert post_expired.supported_steps == ()
        assert any("timed out before starting" in w for w in post_expired.warnings)
        assert devicectl_called is False

    def test_non_mobile_platform_device_does_not_mark_driver_ready(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _setup_genuine_darwin(monkeypatch)
        mac_only = [
            _make_device_entry(
                identifier=_COREDEVICE_IPHONE_ID,
                name="MacBook",
                os_version="15.3",
                platform="macOS",
                device_type="Mac",
                pairing_state="paired",
                tunnel_state="connected",
                transport_type="localNetwork",
            )
        ]

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            out_path = _extract_json_output_path(argv)
            out_path.write_text(json.dumps(_devicectl_list_envelope(mac_only)), encoding="utf-8")
            return _completed(argv)

        monkeypatch.setattr(physical_ios, "run_bounded", _fake_run)
        manifest = PhysicalIosDriver().probe_capabilities()
        assert manifest.status is NodeStatus.OFFLINE
        assert manifest.supported_platforms == ()
        assert manifest.supported_steps == ()

    def test_probe_capabilities_rejects_invalid_deadline_and_labels(self) -> None:
        driver = PhysicalIosDriver()
        with pytest.raises(FabricError):
            driver.probe_capabilities(deadline=True)
        with pytest.raises(FabricError):
            driver.probe_capabilities(deadline=float("nan"))
        with pytest.raises(FabricError):
            driver.probe_capabilities(labels=["bad"])  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Target Resolution, ensure_device, boot_device, stop_device
# ---------------------------------------------------------------------------


class TestLifecycleAndTargetResolution:
    def _mock_devices(
        self,
        monkeypatch: pytest.MonkeyPatch,
        devices: list[dict[str, Any]],
    ) -> list[list[str]]:
        _setup_genuine_darwin(monkeypatch)
        commands: list[list[str]] = []

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            commands.append(list(argv))
            out_path = _extract_json_output_path(argv)
            out_path.write_text(json.dumps(_devicectl_list_envelope(devices)), encoding="utf-8")
            return _completed(argv)

        monkeypatch.setattr(physical_ios, "run_bounded", _fake_run)
        return commands

    def test_list_devices_returns_structured_fields(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._mock_devices(
            monkeypatch,
            [
                _make_device_entry(
                    identifier=_COREDEVICE_IPHONE_ID,
                    udid=_UDID_IPHONE,
                    name="QA iPhone",
                    os_version="18.3",
                    platform="iOS",
                    pairing_state="paired",
                    tunnel_state="connected",
                    transport_type="wired",
                ),
            ],
        )
        listed = PhysicalIosDriver().list_devices()
        assert len(listed) == 1
        dev = listed[0]
        assert dev["name"] == "QA iPhone"
        assert dev["device_id"] == _COREDEVICE_IPHONE_ID
        assert dev["udid"] == _UDID_IPHONE
        assert dev["platform"] == "ios"
        assert dev["runtime"] == "iOS-18.3"
        assert dev["state"] == "connected"
        assert dev["pairing_state"] == "paired"
        assert dev["tunnel_state"] == "connected"
        assert dev["transport"] == "usb"

    @pytest.mark.parametrize(
        "target",
        [
            _COREDEVICE_IPHONE_ID,
            _COREDEVICE_IPHONE_ID.lower(),
            _UDID_IPHONE,
            "QA iPhone",
            "qa iphone",
        ],
    )
    def test_boot_device_resolves_by_id_udid_and_name_without_claiming_ownership(
        self, monkeypatch: pytest.MonkeyPatch, target: str
    ) -> None:
        self._mock_devices(
            monkeypatch,
            [
                _make_device_entry(
                    identifier=_COREDEVICE_IPHONE_ID,
                    udid=_UDID_IPHONE,
                    name="QA iPhone",
                    os_version="18.3",
                ),
            ],
        )
        driver = PhysicalIosDriver()
        res = driver.boot_device(target)
        assert res.ok is True
        assert res.action == "boot-device"
        assert res.data["action"] == "already_running"
        assert res.data["lifecycle_transition"] == "already_running"
        assert res.data["prior_state"] == "running"
        assert res.data["partial_boot"] is False
        assert res.data["device_id"] == _COREDEVICE_IPHONE_ID
        assert res.data["hardware_udid"] == _UDID_IPHONE

        ledger = driver.last_boot_transition
        assert ledger is not None
        assert ledger["did_transition"] is False
        assert ledger["attempted"] is False
        assert ledger["prior_state"] == "running"
        assert ledger["device"] == _COREDEVICE_IPHONE_ID

        started_by_us, already_booted, uncertain, unknown = reconcile_boot_ownership(
            driver,
            boot_res=res,
            boot_exc=None,
            created_by_ensure=False,
        )
        assert (started_by_us, already_booted, uncertain, unknown) == (False, True, False, False)

    def test_target_resolution_prefers_case_sensitive_name_and_rejects_ambiguity(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._mock_devices(
            monkeypatch,
            [
                _make_device_entry(
                    identifier=_COREDEVICE_IPHONE_ID, udid="UDID-1", name="LabPhone"
                ),
                _make_device_entry(identifier=_COREDEVICE_IPAD_ID, udid="UDID-2", name="labphone"),
            ],
        )
        driver = PhysicalIosDriver()
        # Case-sensitive exact match succeeds uniquely.
        exact = driver.boot_device("LabPhone")
        assert exact.data["device_id"] == _COREDEVICE_IPHONE_ID

        # Case-insensitive match colliding across two names fails closed.
        with pytest.raises(FabricError, match="Ambiguous physical iOS device target"):
            driver.boot_device("LABPHONE")
        assert driver.last_boot_transition is not None
        assert driver.last_boot_transition["did_transition"] is False

    def test_target_resolution_rejects_duplicate_exact_names(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._mock_devices(
            monkeypatch,
            [
                _make_device_entry(identifier=_COREDEVICE_IPHONE_ID, udid="UDID-1", name="iPhone"),
                _make_device_entry(identifier=_COREDEVICE_IPAD_ID, udid="UDID-2", name="iPhone"),
            ],
        )
        with pytest.raises(FabricError, match="Ambiguous physical iOS device target"):
            PhysicalIosDriver().boot_device("iPhone")

    @pytest.mark.parametrize(
        ("pairing_state", "tunnel_state", "expected_state"),
        [
            ("unpaired", "connected", "unpaired"),
            ("paired", "disconnected", "disconnected"),
            ("paired", "unavailable", "disconnected"),
        ],
    )
    def test_target_resolution_rejects_unpaired_or_disconnected_device(
        self,
        monkeypatch: pytest.MonkeyPatch,
        pairing_state: str,
        tunnel_state: str,
        expected_state: str,
    ) -> None:
        self._mock_devices(
            monkeypatch,
            [
                _make_device_entry(
                    identifier=_COREDEVICE_IPHONE_ID,
                    udid=_UDID_IPHONE,
                    name="QA iPhone",
                    pairing_state=pairing_state,
                    tunnel_state=tunnel_state,
                ),
            ],
        )
        driver = PhysicalIosDriver()
        with pytest.raises(FabricError, match=f"state={expected_state}"):
            driver.boot_device("QA iPhone")
        assert driver.last_boot_transition is not None
        assert driver.last_boot_transition["did_transition"] is False

    @pytest.mark.parametrize("collision_kind", ["device_id", "udid"])
    def test_explicit_id_or_udid_of_unavailable_device_never_falls_back_to_other_display_name(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        collision_kind: str,
    ) -> None:
        """CodeRabbit R1 (499-501): explicit ID/UDID match takes precedence over readiness."""
        target_token = (
            _COREDEVICE_DISCONNECTED_ID if collision_kind == "device_id" else _UDID_UNPAIRED
        )
        unavailable_dev = _make_device_entry(
            identifier=_COREDEVICE_DISCONNECTED_ID,
            udid=_UDID_UNPAIRED,
            name="Disconnected Target",
            pairing_state="paired" if collision_kind == "device_id" else "unpaired",
            tunnel_state="disconnected" if collision_kind == "device_id" else "connected",
        )
        connected_decoy = _make_device_entry(
            identifier=_COREDEVICE_IPHONE_ID,
            udid=_UDID_IPHONE,
            name=target_token,
            pairing_state="paired",
            tunnel_state="connected",
        )
        self._mock_devices(monkeypatch, [unavailable_dev, connected_decoy])
        driver = PhysicalIosDriver()

        ipa_file = tmp_path / "App.ipa"
        ipa_file.write_bytes(b"PK\x03\x04fake")

        with pytest.raises(FabricError, match="is not ready"):
            driver.boot_device(target_token)
        with pytest.raises(FabricError, match="is not ready"):
            driver.install_app(target_token, ipa_file)
        with pytest.raises(FabricError, match="is not ready"):
            driver.launch_app(target_token, "com.example.demo")
        with pytest.raises(FabricError, match="is not ready"):
            driver.ensure_device(
                DeviceSpec(name=target_token, platform="ios", preset="iPhone 16 Pro")
            )
        with pytest.raises(FabricError, match="is not ready"):
            driver.ensure_device(DeviceSpec(name="lab-phone", platform="ios", preset=target_token))

    def test_unique_display_name_still_resolves_ready_device_when_disconnected_shares_name(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._mock_devices(
            monkeypatch,
            [
                _make_device_entry(
                    identifier=_COREDEVICE_DISCONNECTED_ID,
                    udid=_UDID_DISCONNECTED,
                    name="LabPhone",
                    pairing_state="paired",
                    tunnel_state="disconnected",
                ),
                _make_device_entry(
                    identifier=_COREDEVICE_IPHONE_ID,
                    udid=_UDID_IPHONE,
                    name="LabPhone",
                    pairing_state="paired",
                    tunnel_state="connected",
                ),
            ],
        )
        res = PhysicalIosDriver().boot_device("LabPhone")
        assert res.ok is True
        assert res.data["device_id"] == _COREDEVICE_IPHONE_ID

    def test_live_operations_enforce_genuine_apple_host_and_cache_positive_only(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """CodeRabbit R1 (625-631): all live operations fail closed on non-Apple Darwin."""
        ipa_file = tmp_path / "App.ipa"
        ipa_file.write_bytes(b"PK\x03\x04fake")

        # 1. Non-Apple Darwin (KVM/QEMU) must fail closed on every live operation without devicectl.
        _setup_genuine_darwin(monkeypatch, arch="x86_64")
        seen_cmds: list[list[str]] = []

        def _fake_kvm_darwin(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            resp = _sysctl_response(
                argv,
                hv_vmm_present="1",
                hw_model="MacPro7,1",
                cpu_brand="Common KVM processor",
            )
            if resp is not None:
                return resp
            raise AssertionError(f"devicectl must NEVER run on non-Apple Darwin: {argv}")

        monkeypatch.setattr(physical_ios, "run_bounded", _fake_kvm_darwin)
        kvm_driver = PhysicalIosDriver()

        # dry_run remains completely free of subprocess calls even on non-Apple Darwin.
        dry_ens = kvm_driver.ensure_device(
            DeviceSpec(name="lab-phone", platform="ios", preset="Lab iPhone"),
            dry_run=True,
        )
        dry_boot = kvm_driver.boot_device("lab-phone", dry_run=True)
        assert dry_ens.ok is True
        assert dry_boot.ok is True
        assert seen_cmds == []

        with pytest.raises(FabricError, match="Genuine Apple hardware could not be verified"):
            kvm_driver.list_devices()
        with pytest.raises(FabricError, match="Genuine Apple hardware could not be verified"):
            kvm_driver.ensure_device(
                DeviceSpec(name="lab-phone", platform="ios", preset="Lab iPhone")
            )
        with pytest.raises(FabricError, match="Genuine Apple hardware could not be verified"):
            kvm_driver.boot_device(_COREDEVICE_IPHONE_ID)
        with pytest.raises(FabricError, match="Genuine Apple hardware could not be verified"):
            kvm_driver.install_app(_COREDEVICE_IPHONE_ID, ipa_file)
        with pytest.raises(FabricError, match="Genuine Apple hardware could not be verified"):
            kvm_driver.launch_app(_COREDEVICE_IPHONE_ID, "com.example.demo")
        assert not any("devicectl" in cmd for cmd in seen_cmds)

        # 2. Transient sysctl timeout is NOT cached; positive check IS cached afterwards.
        _setup_genuine_darwin(monkeypatch, arch="arm64")
        sysctl_calls = 0
        fail_sysctl = True

        def _fake_transient(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            nonlocal sysctl_calls
            if argv[0] == "/usr/sbin/sysctl":
                sysctl_calls += 1
                if fail_sysctl:
                    raise subprocess.TimeoutExpired(argv, 5.0)
                resp = _sysctl_response(argv)
                assert resp is not None
                return resp
            out_path = _extract_json_output_path(argv)
            out_path.write_text(
                json.dumps(_devicectl_list_envelope([_make_device_entry()])),
                encoding="utf-8",
            )
            return _completed(argv)

        monkeypatch.setattr(physical_ios, "run_bounded", _fake_transient)
        cached_driver = PhysicalIosDriver()

        with pytest.raises(FabricError, match="Genuine Apple hardware could not be verified"):
            cached_driver.list_devices()
        assert sysctl_calls >= 1

        # Now sysctl succeeds -> live operation succeeds and caches positive Apple hardware.
        fail_sysctl = False
        sysctl_before_success = sysctl_calls
        listed1 = cached_driver.list_devices()
        assert len(listed1) == 1
        assert sysctl_calls > sysctl_before_success

        # Second call reuses positive cache without additional sysctl invocations.
        sysctl_after_success = sysctl_calls
        listed2 = cached_driver.list_devices()
        assert len(listed2) == 1
        assert sysctl_calls == sysctl_after_success

    def test_ensure_device_verifies_without_mutating_and_checks_platform_and_runtime(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        commands = self._mock_devices(
            monkeypatch,
            [
                _make_device_entry(
                    identifier=_COREDEVICE_IPHONE_ID,
                    udid=_UDID_IPHONE,
                    name="QA iPhone",
                    os_version="18.3",
                    platform="iOS",
                    marketing_name="iPhone 16 Pro",
                ),
            ],
        )
        driver = PhysicalIosDriver()

        # dry_run spawns zero subprocesses.
        dry = driver.ensure_device(
            DeviceSpec(name="lab-phone", platform="ios", preset="QA iPhone", runtime="iOS-18.3"),
            dry_run=True,
        )
        assert dry.ok is True
        assert dry.data["dry_run"] is True
        assert commands == []

        # Match by preset (name) + runtime alias ("18.3").
        res = driver.ensure_device(
            DeviceSpec(name="lab-phone", platform="ios", preset="QA iPhone", runtime="18.3")
        )
        assert res.ok is True
        assert res.data["action"] == "verified"
        assert res.data["created"] is False
        assert res.data["device_id"] == _COREDEVICE_IPHONE_ID
        assert res.data["hardware_udid"] == _UDID_IPHONE
        assert len(commands) == 1
        assert commands[0][:4] == ["/usr/bin/xcrun", "devicectl", "list", "devices"]

        # Match by marketingName preset.
        res_model = driver.ensure_device(
            DeviceSpec(name="lab-phone", platform="ios", preset="iPhone 16 Pro", runtime="iOS 18.3")
        )
        assert res_model.ok is True
        assert res_model.data["device_id"] == _COREDEVICE_IPHONE_ID

        # Runtime mismatch fails closed.
        with pytest.raises(FabricError, match="does not match requested runtime"):
            driver.ensure_device(
                DeviceSpec(name="lab-phone", platform="ios", preset="QA iPhone", runtime="iOS-27.2")
            )

        # Platform mismatch fails closed.
        with pytest.raises(FabricError, match="does not match requested platform"):
            driver.ensure_device(
                DeviceSpec(name="lab-phone", platform="ipados", preset="QA iPhone")
            )

        # Unsupported platform fails closed before invoking devicectl.
        commands.clear()
        with pytest.raises(FabricError, match="does not support platform"):
            driver.ensure_device(DeviceSpec(name="mac", platform="macos", preset="Mac"))
        assert commands == []

    def test_ensure_device_matches_ipados_spec_for_ipad_reporting_ios_platform(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._mock_devices(
            monkeypatch,
            [
                _make_device_entry(
                    identifier=_COREDEVICE_IPAD_ID,
                    udid=_UDID_IPAD,
                    name="QA iPad",
                    os_version="18.3",
                    platform="iOS",
                    device_type="iPad",
                    marketing_name="iPad Pro",
                    product_type="iPad16,3",
                )
            ],
        )
        res = PhysicalIosDriver().ensure_device(
            DeviceSpec(name="lab-ipad", platform="ipados", preset="QA iPad", runtime="iPadOS-18.3")
        )
        assert res.ok is True
        assert res.data["device_id"] == _COREDEVICE_IPAD_ID
        assert res.data["platform"] == "ipados"
        assert res.data["runtime"] == "iPadOS-18.3"

    @pytest.mark.parametrize("dry_run", [False, True])
    def test_stop_device_always_fails_closed_with_zero_subprocesses(
        self, monkeypatch: pytest.MonkeyPatch, dry_run: bool
    ) -> None:
        def _forbid_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            raise AssertionError(f"stop_device must never run subprocesses: {argv}")

        monkeypatch.setattr(physical_ios, "run_bounded", _forbid_run)

        res = PhysicalIosDriver().stop_device(_COREDEVICE_IPHONE_ID, dry_run=dry_run)
        assert res.ok is False
        assert res.action == "stop-device"
        assert res.data["supported"] is False
        assert res.data["non_destructive"] is True
        assert "Refusing to stop or power off physical iOS device" in res.detail
        assert "non-destructive and externally managed" in res.detail


# ---------------------------------------------------------------------------
# install_app, launch_app, screenshot
# ---------------------------------------------------------------------------


class TestAppInstallLaunchAndScreenshot:
    def test_install_app_accepts_app_bundle_and_ipa_with_exact_argv(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        _setup_genuine_darwin(monkeypatch)
        app_dir = tmp_path / "Demo.app"
        app_dir.mkdir()
        ipa_file = tmp_path / "Demo.ipa"
        ipa_file.write_bytes(b"PK\x03\x04fake-ipa")

        seen_install_argvs: list[list[str]] = []
        seen_tmp_dirs: list[Path] = []

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            out_path = _extract_json_output_path(argv)
            seen_tmp_dirs.append(out_path.parent)
            assert stat.S_IMODE(os.stat(out_path.parent).st_mode) == 0o700
            if argv[2:4] == ["list", "devices"]:
                out_path.write_text(
                    json.dumps(_devicectl_list_envelope([_make_device_entry()])),
                    encoding="utf-8",
                )
                return _completed(argv)
            if argv[2:5] == ["device", "install", "app"]:
                seen_install_argvs.append(list(argv))
                out_path.write_text(
                    json.dumps(
                        {
                            "info": {"outcome": "success"},
                            "result": {"installedApplications": [{"bundleID": "com.example.demo"}]},
                        }
                    ),
                    encoding="utf-8",
                )
                return _completed(argv)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(physical_ios, "run_bounded", _fake_run)
        driver = PhysicalIosDriver()

        res_app = driver.install_app("Lab iPhone 16 Pro", app_dir, timeout=90.0)
        assert res_app.ok is True
        assert res_app.data["device_id"] == _COREDEVICE_IPHONE_ID
        assert res_app.data["bundle_id"] == "com.example.demo"

        res_ipa = driver.install_app(_UDID_IPHONE, ipa_file, timeout=90.0)
        assert res_ipa.ok is True
        assert res_ipa.data["device_id"] == _COREDEVICE_IPHONE_ID

        assert len(seen_install_argvs) == 2
        for argv, expected_path in zip(
            seen_install_argvs, [app_dir.resolve(), ipa_file.resolve()], strict=True
        ):
            assert argv[:7] == [
                "/usr/bin/xcrun",
                "devicectl",
                "device",
                "install",
                "app",
                "--device",
                _COREDEVICE_IPHONE_ID,
            ]
            assert argv[7] == "--json-output"
            assert argv[9:] == ["--", str(expected_path)]

        assert all(not d.exists() for d in seen_tmp_dirs)

    def test_install_app_rejects_bad_paths_and_failed_outcomes(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        _setup_genuine_darwin(monkeypatch)
        driver = PhysicalIosDriver()

        # Invalid extension
        bad_zip = tmp_path / "Demo.zip"
        bad_zip.write_bytes(b"zip")
        with pytest.raises(FabricError, match=r"\.app bundle directory or \.ipa"):
            driver.install_app("Lab iPhone", bad_zip)

        # Missing artifact
        with pytest.raises(FabricError, match="does not exist"):
            driver.install_app("Lab iPhone", tmp_path / "Missing.ipa")

        # File with .app suffix
        file_app = tmp_path / "Fake.app"
        file_app.write_text("not a dir", encoding="utf-8")
        with pytest.raises(FabricError, match="must be a directory"):
            driver.install_app("Lab iPhone", file_app)

        # Directory with .ipa suffix
        dir_ipa = tmp_path / "Fake.ipa"
        dir_ipa.mkdir()
        with pytest.raises(FabricError, match="must be a regular file"):
            driver.install_app("Lab iPhone", dir_ipa)

        # NUL / newline control chars rejected BEFORE stat/resolve
        with pytest.raises(FabricError, match="control characters"):
            driver.install_app("Lab iPhone", Path("/tmp/bad\x00.ipa"))
        with pytest.raises(FabricError, match="control characters"):
            driver.install_app("Lab iPhone", Path("/tmp/bad\n.app"))

        # Exit 0 but info.outcome != "success" fails closed
        good_ipa = tmp_path / "Signed.ipa"
        good_ipa.write_bytes(b"ipa")

        def _fake_outcome_fail(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            out_path = _extract_json_output_path(argv)
            if argv[2:4] == ["list", "devices"]:
                out_path.write_text(
                    json.dumps(_devicectl_list_envelope([_make_device_entry()])),
                    encoding="utf-8",
                )
                return _completed(argv)
            out_path.write_text(
                json.dumps(
                    {
                        "info": {"outcome": "failure"},
                        "error": {"localizedDescription": "Code signature invalid"},
                    }
                ),
                encoding="utf-8",
            )
            return _completed(argv, returncode=0)

        monkeypatch.setattr(physical_ios, "run_bounded", _fake_outcome_fail)
        with pytest.raises(FabricError, match="Code signature invalid"):
            driver.install_app(_COREDEVICE_IPHONE_ID, good_ipa)

    def test_launch_app_argv_with_and_without_args_and_pid_extraction(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _setup_genuine_darwin(monkeypatch)
        seen_launch_argvs: list[list[str]] = []

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            out_path = _extract_json_output_path(argv)
            if argv[2:4] == ["list", "devices"]:
                out_path.write_text(
                    json.dumps(_devicectl_list_envelope([_make_device_entry()])),
                    encoding="utf-8",
                )
                return _completed(argv)
            if argv[2:5] == ["device", "process", "launch"]:
                seen_launch_argvs.append(list(argv))
                out_path.write_text(
                    json.dumps(
                        {
                            "info": {"outcome": "success"},
                            "result": {"process": {"processIdentifier": 4321}},
                        }
                    ),
                    encoding="utf-8",
                )
                return _completed(argv)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(physical_ios, "run_bounded", _fake_run)
        driver = PhysicalIosDriver()

        res_no_args = driver.launch_app(_COREDEVICE_IPHONE_ID, "com.example.demo")
        assert res_no_args.ok is True
        assert res_no_args.data["pid"] == 4321
        assert res_no_args.data["args"] == []

        res_with_args = driver.launch_app(
            _COREDEVICE_IPHONE_ID,
            "com.example.demo",
            args=("--mode", "smoke", "-AppleLanguages", "(en)"),
        )
        assert res_with_args.ok is True
        assert res_with_args.data["args"] == ["--mode", "smoke", "-AppleLanguages", "(en)"]

        assert len(seen_launch_argvs) == 2
        no_args_argv = seen_launch_argvs[0]
        assert no_args_argv[:8] == [
            "/usr/bin/xcrun",
            "devicectl",
            "device",
            "process",
            "launch",
            "--device",
            _COREDEVICE_IPHONE_ID,
            "--json-output",
        ]
        assert no_args_argv[9:] == ["com.example.demo"]
        assert "--" not in no_args_argv

        with_args_argv = seen_launch_argvs[1]
        assert with_args_argv[9:] == [
            "com.example.demo",
            "--",
            "--mode",
            "smoke",
            "-AppleLanguages",
            "(en)",
        ]

    def test_launch_app_rejects_invalid_bundle_id_args_and_failed_outcome(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _setup_genuine_darwin(monkeypatch)
        driver = PhysicalIosDriver()

        for bad_bid in ("", "-com.evil", "com..evil", "com.bad/app", "bad id"):
            with pytest.raises(FabricError):
                driver.launch_app(_COREDEVICE_IPHONE_ID, bad_bid)

        with pytest.raises(FabricError):
            driver.launch_app(
                _COREDEVICE_IPHONE_ID,
                "com.example.demo",
                args=["--not-a-tuple"],  # type: ignore[arg-type]
            )
        with pytest.raises(FabricError):
            driver.launch_app(_COREDEVICE_IPHONE_ID, "com.example.demo", args=("bad\x00arg",))

        def _fake_fail(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            out_path = _extract_json_output_path(argv)
            if argv[2:4] == ["list", "devices"]:
                out_path.write_text(
                    json.dumps(_devicectl_list_envelope([_make_device_entry()])),
                    encoding="utf-8",
                )
                return _completed(argv)
            out_path.write_text(
                json.dumps(
                    {
                        "info": {"outcome": "failure"},
                        "error": {"localizedDescription": "Device is locked"},
                    }
                ),
                encoding="utf-8",
            )
            return _completed(argv, returncode=0)

        monkeypatch.setattr(physical_ios, "run_bounded", _fake_fail)
        with pytest.raises(FabricError, match="Device is locked"):
            driver.launch_app(_COREDEVICE_IPHONE_ID, "com.example.demo")

    def test_screenshot_fails_closed_without_creating_modifying_or_deleting_output_path(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        def _forbid_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            raise AssertionError(f"screenshot must never spawn subprocesses: {argv}")

        monkeypatch.setattr(physical_ios, "run_bounded", _forbid_run)
        driver = PhysicalIosDriver()

        # Case 1: non-existent output path & parent dir remain absent.
        missing_out = tmp_path / "never-created-dir" / "screen.png"
        res_missing = driver.screenshot(_COREDEVICE_IPHONE_ID, missing_out)
        assert res_missing.ok is False
        assert res_missing.action == "screenshot"
        assert res_missing.data["supported"] is False
        assert (
            res_missing.detail
            == "Direct host screenshot capture is unsupported for physical iOS devices "
            "via xcrun devicectl"
        )
        assert not missing_out.exists()
        assert not missing_out.parent.exists()

        # Case 2: pre-existing file remains completely untouched (content & inode).
        existing_out = tmp_path / "existing.png"
        sentinel = b"preserve-me-verbatim"
        existing_out.write_bytes(sentinel)
        before_stat = os.stat(existing_out)

        res_existing = driver.screenshot(_COREDEVICE_IPHONE_ID, existing_out)
        assert res_existing.ok is False
        assert res_existing.data["supported"] is False
        assert existing_out.read_bytes() == sentinel
        assert os.stat(existing_out).st_ino == before_stat.st_ino

    def test_install_symlinked_ipa_and_non_darwin_lifecycle_fail_closed(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        blob = tmp_path / "cas-blob-abcdef"
        blob.write_bytes(b"PK\x03\x04signed")
        link_ipa = tmp_path / "App.ipa"
        os.symlink(blob, link_ipa)

        _setup_genuine_darwin(monkeypatch)
        seen_paths: list[str] = []

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            out_path = _extract_json_output_path(argv)
            if argv[2:4] == ["list", "devices"]:
                out_path.write_text(
                    json.dumps(_devicectl_list_envelope([_make_device_entry()])),
                    encoding="utf-8",
                )
                return _completed(argv)
            seen_paths.append(argv[-1])
            out_path.write_text(
                json.dumps({"info": {"outcome": "success"}, "result": {}}),
                encoding="utf-8",
            )
            return _completed(argv)

        monkeypatch.setattr(physical_ios, "run_bounded", _fake_run)
        res = PhysicalIosDriver().install_app(_COREDEVICE_IPHONE_ID, link_ipa)
        assert res.ok is True
        assert seen_paths == [str(blob.resolve())]

        # Non-Darwin lifecycle methods fail cleanly with FabricError and zero subprocesses.
        monkeypatch.setattr("sys.platform", "linux")
        monkeypatch.setattr(
            physical_ios,
            "run_bounded",
            lambda argv, **_kw: (_ for _ in ()).throw(AssertionError(f"Unexpected cmd: {argv}")),
        )
        driver = PhysicalIosDriver()
        with pytest.raises(FabricError, match="requires a macOS"):
            driver.list_devices()
        with pytest.raises(FabricError, match="requires a macOS"):
            driver.install_app(_COREDEVICE_IPHONE_ID, link_ipa)
        with pytest.raises(FabricError, match="requires a macOS"):
            driver.launch_app(_COREDEVICE_IPHONE_ID, "com.example.demo")

    def test_launch_app_ignores_boolean_pid(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _setup_genuine_darwin(monkeypatch)

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            out_path = _extract_json_output_path(argv)
            if argv[2:4] == ["list", "devices"]:
                out_path.write_text(
                    json.dumps(_devicectl_list_envelope([_make_device_entry()])),
                    encoding="utf-8",
                )
                return _completed(argv)
            out_path.write_text(
                json.dumps(
                    {
                        "info": {"outcome": "success"},
                        "result": {"process": {"processIdentifier": True}},
                    }
                ),
                encoding="utf-8",
            )
            return _completed(argv)

        monkeypatch.setattr(physical_ios, "run_bounded", _fake_run)
        res = PhysicalIosDriver().launch_app(_COREDEVICE_IPHONE_ID, "com.example.demo")
        assert res.ok is True
        assert res.data["pid"] is None


# ---------------------------------------------------------------------------
# Router & Topology End-to-End Contracts
# ---------------------------------------------------------------------------


class TestRouterAndTopologyIntegration:
    def test_router_and_apply_topology_with_physical_ios_driver(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        _setup_genuine_darwin(monkeypatch)
        dev_entry = _make_device_entry(
            identifier=_COREDEVICE_IPHONE_ID,
            udid=_UDID_IPHONE,
            name="Lab iPhone 16 Pro",
            os_version="18.3",
            platform="iOS",
            pairing_state="paired",
            tunnel_state="connected",
            transport_type="wired",
        )

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            out_path = _extract_json_output_path(argv)
            out_path.write_text(
                json.dumps(_devicectl_list_envelope([dev_entry])),
                encoding="utf-8",
            )
            return _completed(argv)

        monkeypatch.setattr(physical_ios, "run_bounded", _fake_run)

        driver = PhysicalIosDriver()
        manifest = driver.probe_capabilities()
        router = PolicyRouter()

        # Without explicit physical opt-in, BOOT must not select physical-ios.
        implicit_explain = router.explain_route(
            [manifest], RouteRequirements(step=StepKind.BOOT, platform="ios")
        )
        assert implicit_explain["matched"] is False

        # Explicit backend=PHYSICAL_IOS selects physical-ios cleanly.
        explicit_decision = router.select_node(
            [manifest],
            RouteRequirements(
                step=StepKind.BOOT,
                platform="ios",
                runtime="iOS 18.3",
                required_backends=(BackendKind.PHYSICAL_IOS,),
            ),
        )
        assert explicit_decision.selected_node.node_id == "local-physical-ios"

        # VERIFY/SIGN/ARCHIVE/BUILD/TEST/SWEEP are never routable to physical-ios.
        for disallowed_step in (
            StepKind.VERIFY,
            StepKind.SIGN,
            StepKind.ARCHIVE,
            StepKind.RELEASE,
            StepKind.BUILD,
            StepKind.TEST,
            StepKind.SWEEP,
        ):
            explain = router.explain_route(
                [manifest],
                RouteRequirements(
                    step=disallowed_step,
                    platform="ios",
                    required_backends=(BackendKind.PHYSICAL_IOS,),
                ),
            )
            assert explain["matched"] is False

        # DriverRegistry.probe_all(timeout=...) forwards deadline cleanly.
        registry = DriverRegistry()
        registry.register(driver)
        probed = registry.probe_all(timeout=5.0)
        assert len(probed) == 1
        assert probed[0].status is NodeStatus.READY

        # Spy on stop_device to guarantee neither apply_topology nor teardown_topology invokes it.
        stop_calls: list[tuple[str, bool]] = []
        orig_stop = driver.stop_device

        def _spy_stop(device_name: str, *, dry_run: bool = False) -> Any:
            stop_calls.append((device_name, dry_run))
            return orig_stop(device_name, dry_run=dry_run)

        monkeypatch.setattr(driver, "stop_device", _spy_stop)

        # End-to-end apply_topology -> teardown_topology -> second project apply_topology.
        # Use distinct project aliases targeting the SAME physical device to verify ownership
        # enforcement is keyed on the physical CoreDevice ID rather than the alias name.
        paths = SimboxPaths(home=tmp_path / "simbox-home")
        spec_a = SimboxProjectSpec(
            project_name="phys-demo-a",
            devices=(
                DeviceSpec(
                    name="lab-iphone-a",
                    platform="ios",
                    preset="Lab iPhone 16 Pro",
                    runtime="iOS-18.3",
                    backend=BackendKind.PHYSICAL_IOS,
                ),
            ),
        )
        spec_b = SimboxProjectSpec(
            project_name="phys-demo-b",
            devices=(
                DeviceSpec(
                    name="qa-iphone-b",
                    platform="ios",
                    preset="Lab iPhone 16 Pro",
                    runtime="iOS-18.3",
                    backend=BackendKind.PHYSICAL_IOS,
                ),
            ),
        )

        apply_a = apply_topology(spec_a, paths=paths, registry=registry, record_provenance=False)
        assert apply_a.ok is True, apply_a.errors
        assert driver.last_boot_transition is not None
        assert driver.last_boot_transition["did_transition"] is False

        # While project A holds ownership, project B (with a different alias) is blocked
        # specifically because the physical CoreDevice ID is already owned by project A.
        with pytest.raises(FabricError) as exc_info:
            apply_topology(spec_b, paths=paths, registry=registry, record_provenance=False)
        conflict_msg = str(exc_info.value)
        assert _COREDEVICE_IPHONE_ID in conflict_msg
        assert "already owned by project 'phys-demo-a'" in conflict_msg

        # Teardown of project A releases ownership non-destructively without calling stop_device.
        down_a = teardown_topology(spec_a, paths=paths, registry=registry)
        assert down_a.ok is True, down_a.errors
        assert stop_calls == []
        state_after_down = load_topology_state(paths)
        assert "phys-demo-a" not in state_after_down.get("projects", {})

        # Project B can now cleanly claim the released physical iOS device under its own alias.
        apply_b = apply_topology(spec_b, paths=paths, registry=registry, record_provenance=False)
        assert apply_b.ok is True, apply_b.errors
        assert stop_calls == []
