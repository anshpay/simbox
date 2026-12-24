"""Isolated unit tests for the Native macOS Execution Fabric Driver."""

from __future__ import annotations

import json
import struct
import subprocess
import zlib
from pathlib import Path
from typing import Any

import pytest

from simbox.errors import FabricError, PolicyViolationError
from simbox.fabric.drivers import mac_native
from simbox.fabric.drivers.mac_native import (
    ALL_MAC_NATIVE_STEPS,
    MacNativeDriver,
    parse_simctl_devices_json,
    parse_simctl_runtimes_json,
    parse_xcode_version,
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
from simbox.fabric.protocol import DriverRegistry
from simbox.fabric.router import PolicyRouter
from simbox.fabric.topology import apply_topology, load_topology_state
from simbox.paths import SimboxPaths

_SAMPLE_UDID = "11111111-2222-3333-4444-555555555555"
_SAMPLE_UDID_2 = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"

_SAMPLE_RUNTIMES_JSON = json.dumps(
    {
        "runtimes": [
            {
                "identifier": "com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                "name": "iOS 27.2",
                "version": "27.2",
                "buildversion": "27B123",
                "platform": "iOS",
                "isAvailable": True,
            },
            {
                "identifier": "com.apple.CoreSimulator.SimRuntime.watchOS-27-2",
                "name": "watchOS 27.2",
                "version": "27.2",
                "buildversion": "27S45",
                "platform": "watchOS",
                "isAvailable": True,
            },
            {
                "identifier": "com.apple.CoreSimulator.SimRuntime.iOS-17-0",
                "name": "iOS 17.0",
                "version": "17.0",
                "buildversion": "21A328",
                "platform": "iOS",
                "isAvailable": False,
            },
        ]
    }
)


def _devices_json(state: str = "Shutdown", *, name: str = "iphone-dev") -> str:
    return json.dumps(
        {
            "devices": {
                "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                    {
                        "name": name,
                        "udid": _SAMPLE_UDID,
                        "state": state,
                        "isAvailable": True,
                    }
                ]
            }
        }
    )


def _make_valid_png(width: int = 2, height: int = 2) -> bytes:
    """Build a minimal RFC 2083-compliant RGBA PNG byte payload."""

    def _chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    rows = bytearray()
    for _ in range(height):
        rows.append(0)  # Filter type 0 (None)
        rows.extend(b"\x10\x20\x30\xff" * width)
    idat = zlib.compress(bytes(rows))
    return (
        b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")
    )


def _completed(
    argv: list[str],
    *,
    returncode: int = 0,
    stdout: str = "",
    stderr: str = "",
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(argv, returncode, stdout, stderr)


def _sysctl_apple_hardware_response(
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


# ---------------------------------------------------------------------------
# Parser tests
# ---------------------------------------------------------------------------


class TestParseXcodeVersion:
    def test_parses_standard_major_minor(self) -> None:
        assert parse_xcode_version("Xcode 27.2\nBuild version 27B123\n") == "27.2"

    def test_parses_major_minor_patch_with_crlf(self) -> None:
        assert parse_xcode_version("Xcode 16.2.1\r\nBuild version 16C5032a\r\n") == "16.2.1"

    def test_rejects_trailing_garbage(self) -> None:
        assert parse_xcode_version("Xcode 27.2abc\nBuild version 27B123\n") is None

    def test_rejects_unicode_digits(self) -> None:
        # Arabic-Indic and fullwidth digits MUST NOT match ASCII [0-9] regex.
        assert parse_xcode_version("Xcode \u0662\u0667.\u0662\nBuild version 27B1\n") is None
        assert parse_xcode_version("Xcode \uff12\uff17.\uff12\nBuild version 27B1\n") is None

    def test_handles_empty_or_error_output(self) -> None:
        assert parse_xcode_version("") is None
        assert parse_xcode_version("xcode-select: error: tool 'xcodebuild' requires Xcode") is None


class TestParseSimctlDevicesJson:
    def test_normalizes_and_sorts_deterministically(self) -> None:
        raw = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.watchOS-27-2": [
                        {
                            "name": "Watch B",
                            "udid": _SAMPLE_UDID_2,
                            "state": "Booted",
                            "isAvailable": True,
                        }
                    ],
                    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                        {
                            "name": "iPhone Z",
                            "udid": _SAMPLE_UDID,
                            "state": "Shutdown",
                            "availability": "(available)",
                        },
                        {
                            "name": "iPhone A",
                            "udid": _SAMPLE_UDID_2,
                            "state": "",
                            "isAvailable": False,
                        },
                        {"name": "missing-udid"},
                        "not-a-dict",
                    ],
                }
            }
        )
        devices = parse_simctl_devices_json(raw)
        assert len(devices) == 3
        assert devices[0] == {
            "name": "iPhone A",
            "udid": _SAMPLE_UDID_2,
            "state": "Unknown",
            "isAvailable": False,
            "runtime": "com.apple.CoreSimulator.SimRuntime.iOS-27-2",
        }
        assert devices[1] == {
            "name": "iPhone Z",
            "udid": _SAMPLE_UDID,
            "state": "Shutdown",
            "isAvailable": True,
            "runtime": "com.apple.CoreSimulator.SimRuntime.iOS-27-2",
        }
        assert devices[2]["name"] == "Watch B"
        assert devices[2]["runtime"] == "com.apple.CoreSimulator.SimRuntime.watchOS-27-2"

    @pytest.mark.parametrize(
        "bad_json",
        [
            "",
            "{not-json",
            '{"devices": NaN}',
            '{"wrong": {}}',
            '["not-an-object"]',
        ],
    )
    def test_rejects_malformed_or_nonstandard_json(self, bad_json: str) -> None:
        with pytest.raises(FabricError):
            parse_simctl_devices_json(bad_json)


class TestParseSimctlRuntimesJson:
    def test_extracts_fields_and_infers_missing_platform(self) -> None:
        raw = json.dumps(
            {
                "runtimes": [
                    {
                        "identifier": "com.apple.CoreSimulator.SimRuntime.visionOS-27-2",
                        "name": "visionOS 27.2",
                        "version": "27.2",
                        "buildversion": "27N10",
                        "isAvailable": True,
                    },
                    {
                        "identifier": "com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                        "name": "iOS 27.2",
                        "version": "27.2",
                        "buildversion": "27B123",
                        "platform": "iOS",
                        "isAvailable": True,
                    },
                    {"name": "missing-identifier"},
                ]
            }
        )
        runtimes = parse_simctl_runtimes_json(raw)
        assert len(runtimes) == 2
        assert runtimes[0] == {
            "identifier": "com.apple.CoreSimulator.SimRuntime.iOS-27-2",
            "name": "iOS 27.2",
            "version": "27.2",
            "buildversion": "27B123",
            "platform": "iOS",
            "isAvailable": True,
        }
        assert runtimes[1]["platform"] == "visionOS"
        assert runtimes[1]["buildversion"] == "27N10"

    @pytest.mark.parametrize(
        "bad_json",
        [
            "",
            "{bad",
            '{"runtimes": Infinity}',
            '{"runtimes": "not-a-list"}',
            "{}",
        ],
    )
    def test_rejects_malformed_json(self, bad_json: str) -> None:
        with pytest.raises(FabricError):
            parse_simctl_runtimes_json(bad_json)


# ---------------------------------------------------------------------------
# probe_capabilities tests
# ---------------------------------------------------------------------------


class TestProbeCapabilities:
    def test_properties(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(mac_native.sys, "platform", "linux")
        linux_driver = MacNativeDriver()
        assert linux_driver.backend is BackendKind.MAC_NATIVE
        assert linux_driver.provenance is HardwareProvenance.EXTERNAL_PROVIDER

        monkeypatch.setattr(mac_native.sys, "platform", "darwin")
        monkeypatch.setattr(mac_native.platform, "machine", lambda: "arm64")
        monkeypatch.setattr(
            mac_native.shutil,
            "which",
            lambda name: "/usr/sbin/sysctl" if name == "sysctl" else None,
        )

        def _fake_sysctl(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            resp = _sysctl_apple_hardware_response(argv)
            if resp is not None:
                return resp
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_native, "run_bounded", _fake_sysctl)
        mac_driver = MacNativeDriver()
        assert mac_driver.backend is BackendKind.MAC_NATIVE
        assert mac_driver.provenance is HardwareProvenance.APPLE_HARDWARE

    def test_linux_returns_unsupported_with_zero_subprocesses(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[list[str]] = []

        def _forbid_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            raise AssertionError("No subprocess should be invoked on non-darwin hosts")

        monkeypatch.setattr(mac_native.sys, "platform", "linux")
        monkeypatch.setattr(mac_native.platform, "machine", lambda: "x86_64")
        monkeypatch.setattr(mac_native, "run_bounded", _forbid_run)

        driver = MacNativeDriver()
        manifest = driver.probe_capabilities(node_id="mac-check", labels=("ci",))

        assert calls == []
        assert manifest.status is NodeStatus.UNSUPPORTED
        assert manifest.backend is BackendKind.MAC_NATIVE
        assert manifest.provenance is HardwareProvenance.EXTERNAL_PROVIDER
        assert driver.provenance is HardwareProvenance.EXTERNAL_PROVIDER
        assert manifest.node_id == "mac-check"
        assert manifest.supported_steps == ()
        assert manifest.supported_runtimes == ()
        assert "ci" in manifest.labels
        assert "apple-hardware" not in manifest.labels
        assert "apple-silicon" not in manifest.labels

    def test_darwin_arm64_ready_with_xcode_27_2_runtimes_and_xtool(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        which_map = {
            "xcrun": "/usr/bin/xcrun",
            "xcodebuild": "/usr/bin/xcodebuild",
            "xtool": "/opt/homebrew/bin/xtool",
            "sysctl": "/usr/sbin/sysctl",
        }
        seen_cmds: list[tuple[list[str], str | None, int]] = []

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
            seen_cmds.append((list(argv), env.get("LC_ALL"), max_bytes))
            sysctl_resp = _sysctl_apple_hardware_response(argv)
            if sysctl_resp is not None:
                return sysctl_resp
            if argv == ["/usr/bin/xcodebuild", "-version"]:
                return _completed(argv, stdout="Xcode 27.2\nBuild version 27B123\n")
            if argv == ["/usr/bin/xcrun", "simctl", "list", "runtimes", "--json"]:
                return _completed(argv, stdout=_SAMPLE_RUNTIMES_JSON)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_native.sys, "platform", "darwin")
        monkeypatch.setattr(mac_native.platform, "machine", lambda: "arm64")
        monkeypatch.setattr(mac_native.os, "cpu_count", lambda: 12)
        monkeypatch.setattr(mac_native.shutil, "which", lambda name: which_map.get(name))
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        driver = MacNativeDriver()
        registry = DriverRegistry()
        registry.register(driver)
        assert not seen_cmds
        manifest = registry.probe_all(labels=("team-mac",))[0]
        assert sum(cmd[-1] == "hw.model" for cmd, _, _ in seen_cmds) == 1
        router = PolicyRouter()
        assert router.evaluate_node(manifest, RouteRequirements(StepKind.BUILD, platform="macos"))[
            0
        ]
        assert not router.evaluate_node(
            manifest, RouteRequirements(StepKind.BOOT, platform="macos")
        )[0]
        with pytest.raises(FabricError, match="macOS VMs"):
            driver.ensure_device(DeviceSpec("ci", "macos", "macos26-x64"))

        assert manifest.status is NodeStatus.READY
        assert manifest.provenance is HardwareProvenance.APPLE_HARDWARE
        assert driver.provenance is HardwareProvenance.APPLE_HARDWARE
        assert manifest.host_os == "darwin"
        assert manifest.host_arch == "arm64"
        assert manifest.cpu_cores == 12
        assert manifest.memory_gb == 32.0
        assert manifest.gpu_available is True
        assert manifest.xcode_version == "27.2"
        assert manifest.engine_version == "xcode-27.2"
        assert manifest.supported_steps == ALL_MAC_NATIVE_STEPS
        assert manifest.supported_runtimes == (
            "com.apple.CoreSimulator.SimRuntime.iOS-27-2",
            "iOS 27.2 (27B123)",
            "com.apple.CoreSimulator.SimRuntime.watchOS-27-2",
            "watchOS 27.2 (27S45)",
        )
        assert "27B123" not in manifest.supported_runtimes
        assert "27S45" not in manifest.supported_runtimes
        assert "iOS 27.2" not in manifest.supported_runtimes
        assert "watchOS 27.2" not in manifest.supported_runtimes
        assert "iOS 17.0" not in manifest.supported_runtimes
        assert "21A328" not in manifest.supported_runtimes
        assert {"ios", "ipados", "watchos", "macos"}.issubset(set(manifest.supported_platforms))
        assert {"local", "macos", "apple-hardware", "apple-silicon", "xtool", "team-mac"}.issubset(
            set(manifest.labels)
        )
        assert all(lc_all == "C" for _, lc_all, _ in seen_cmds)
        limits_by_cmd = {tuple(cmd): limit for cmd, _, limit in seen_cmds}
        assert limits_by_cmd[("/usr/sbin/sysctl", "-n", "kern.hv_vmm_present")] == 256 * 1024
        assert limits_by_cmd[("/usr/sbin/sysctl", "-n", "hw.model")] == 256 * 1024
        assert limits_by_cmd[("/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string")] == 256 * 1024
        assert limits_by_cmd[("/usr/sbin/sysctl", "-n", "hw.memsize")] == 256 * 1024
        assert limits_by_cmd[("/usr/bin/xcodebuild", "-version")] == 256 * 1024
        assert (
            limits_by_cmd[("/usr/bin/xcrun", "simctl", "list", "runtimes", "--json")]
            == 4 * 1024 * 1024
        )

    def test_darwin_missing_xcrun_returns_offline_and_memory_fallback(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(mac_native.sys, "platform", "darwin")
        monkeypatch.setattr(mac_native.platform, "machine", lambda: "arm64")
        monkeypatch.setattr(mac_native.shutil, "which", lambda _name: None)

        driver = MacNativeDriver()
        manifest = driver.probe_capabilities()

        assert manifest.status is NodeStatus.OFFLINE
        assert manifest.provenance is HardwareProvenance.EXTERNAL_PROVIDER
        assert driver.provenance is HardwareProvenance.EXTERNAL_PROVIDER
        assert manifest.memory_gb >= 1.0
        assert manifest.supported_steps == ()
        assert manifest.xcode_version is None
        assert "apple-hardware" not in manifest.labels
        assert "apple-silicon" not in manifest.labels
        assert "xtool" not in manifest.labels
        assert any("Genuine Apple hardware could not be verified" in w for w in manifest.warnings)

    def test_darwin_xcrun_without_xcodebuild_returns_degraded(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        which_map = {"xcrun": "/usr/bin/xcrun", "sysctl": "/usr/sbin/sysctl"}

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            if argv == ["/usr/sbin/sysctl", "-n", "hw.memsize"]:
                return _completed(argv, returncode=1, stderr="sysctl failed")
            sysctl_resp = _sysctl_apple_hardware_response(argv, mem_bytes=None)
            if sysctl_resp is not None:
                return sysctl_resp
            if argv == ["/usr/bin/xcrun", "simctl", "list", "runtimes", "--json"]:
                return _completed(argv, stdout=_SAMPLE_RUNTIMES_JSON)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_native.sys, "platform", "darwin")
        monkeypatch.setattr(mac_native.platform, "machine", lambda: "arm64")
        monkeypatch.setattr(mac_native.shutil, "which", lambda name: which_map.get(name))
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        manifest = MacNativeDriver().probe_capabilities()

        assert manifest.status is NodeStatus.DEGRADED
        assert manifest.provenance is HardwareProvenance.APPLE_HARDWARE
        assert manifest.memory_gb >= 1.0
        assert manifest.xcode_version is None
        assert manifest.supported_steps == (
            StepKind.BOOT,
            StepKind.DEV_RUN,
            StepKind.VERIFY,
            StepKind.SWEEP,
        )
        assert StepKind.SIGN not in manifest.supported_steps
        assert StepKind.ARCHIVE not in manifest.supported_steps
        assert StepKind.RELEASE not in manifest.supported_steps

    def test_darwin_xcode_only_without_simctl_runtimes_omits_xctest(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        which_map = {
            "xcrun": "/usr/bin/xcrun",
            "xcodebuild": "/usr/bin/xcodebuild",
            "sysctl": "/usr/sbin/sysctl",
        }
        monkeypatch.setattr(mac_native.sys, "platform", "darwin")
        monkeypatch.setattr(mac_native.platform, "machine", lambda: "arm64")
        monkeypatch.setattr(mac_native.shutil, "which", lambda name: which_map.get(name))

        # 1. simctl runtime discovery fails while xcodebuild succeeds.
        def _fake_simctl_error(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            sysctl_resp = _sysctl_apple_hardware_response(argv)
            if sysctl_resp is not None:
                return sysctl_resp
            if argv == ["/usr/bin/xcodebuild", "-version"]:
                return _completed(argv, stdout="Xcode 27.2\nBuild version 27B123\n")
            if argv == ["/usr/bin/xcrun", "simctl", "list", "runtimes", "--json"]:
                return _completed(argv, returncode=1, stderr="CoreSimulatorService unavailable")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_native, "run_bounded", _fake_simctl_error)
        manifest_err = MacNativeDriver().probe_capabilities()
        assert manifest_err.status is NodeStatus.DEGRADED
        assert manifest_err.xcode_version == "27.2"
        assert StepKind.XCTEST not in manifest_err.supported_steps
        assert StepKind.BOOT not in manifest_err.supported_steps
        assert StepKind.BUILD in manifest_err.supported_steps
        assert StepKind.SIGN in manifest_err.supported_steps
        assert StepKind.ARCHIVE in manifest_err.supported_steps
        assert StepKind.RELEASE in manifest_err.supported_steps

        # 2. simctl succeeds but zero available runtimes are installed.
        no_avail_runtimes = json.dumps(
            {
                "runtimes": [
                    {
                        "identifier": "com.apple.CoreSimulator.SimRuntime.iOS-17-0",
                        "name": "iOS 17.0",
                        "version": "17.0",
                        "buildversion": "21A328",
                        "platform": "iOS",
                        "isAvailable": False,
                    }
                ]
            }
        )

        def _fake_no_runtimes(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            sysctl_resp = _sysctl_apple_hardware_response(argv)
            if sysctl_resp is not None:
                return sysctl_resp
            if argv == ["/usr/bin/xcodebuild", "-version"]:
                return _completed(argv, stdout="Xcode 27.2\nBuild version 27B123\n")
            if argv == ["/usr/bin/xcrun", "simctl", "list", "runtimes", "--json"]:
                return _completed(argv, stdout=no_avail_runtimes)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_native, "run_bounded", _fake_no_runtimes)
        manifest_empty = MacNativeDriver().probe_capabilities()
        assert manifest_empty.status is NodeStatus.DEGRADED
        assert manifest_empty.xcode_version == "27.2"
        assert StepKind.XCTEST not in manifest_empty.supported_steps
        assert StepKind.BUILD in manifest_empty.supported_steps
        assert any("No available CoreSimulator runtimes" in w for w in manifest_empty.warnings)

    def test_darwin_provenance_bare_metal_and_virtual_mac_accepted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        which_map = {
            "xcrun": "/usr/bin/xcrun",
            "xcodebuild": "/usr/bin/xcodebuild",
            "sysctl": "/usr/sbin/sysctl",
        }
        monkeypatch.setattr(mac_native.sys, "platform", "darwin")
        monkeypatch.setattr(mac_native.shutil, "which", lambda name: which_map.get(name))

        # (a) Bare-metal Apple Silicon Mac -> APPLE_HARDWARE
        monkeypatch.setattr(mac_native.platform, "machine", lambda: "arm64")

        def _fake_bare_metal(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            sysctl_resp = _sysctl_apple_hardware_response(
                argv,
                hv_vmm_present="0",
                hw_model="Mac15,6",
                cpu_brand="Apple M3 Pro",
            )
            if sysctl_resp is not None:
                return sysctl_resp
            if argv == ["/usr/bin/xcodebuild", "-version"]:
                return _completed(argv, stdout="Xcode 27.2\nBuild version 27B123\n")
            if argv == ["/usr/bin/xcrun", "simctl", "list", "runtimes", "--json"]:
                return _completed(argv, stdout=_SAMPLE_RUNTIMES_JSON)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_native, "run_bounded", _fake_bare_metal)
        bare_driver = MacNativeDriver()
        bare_manifest = bare_driver.probe_capabilities()
        assert bare_manifest.provenance is HardwareProvenance.APPLE_HARDWARE
        assert bare_driver.provenance is HardwareProvenance.APPLE_HARDWARE
        assert "apple-hardware" in bare_manifest.labels
        assert "apple-silicon" in bare_manifest.labels
        assert bare_manifest.warnings == ()

        router = PolicyRouter()
        decision = router.select_node(
            [bare_manifest], RouteRequirements(step=StepKind.SIGN, platform="ios")
        )
        assert decision.selected_node.node_id == bare_manifest.node_id

        # (b) Apple Virtualization.framework VirtualMac2,1 on arm64 -> APPLE_HARDWARE
        for virtual_cpu_brand in ("Apple Virtualization Generic CPU", "Apple M3"):

            def _fake_virtual_mac(
                argv: list[str],
                *,
                _brand: str = virtual_cpu_brand,
                **_kwargs: Any,
            ) -> subprocess.CompletedProcess[str]:
                sysctl_resp = _sysctl_apple_hardware_response(
                    argv,
                    hv_vmm_present="1",
                    hw_model="VirtualMac2,1",
                    cpu_brand=_brand,
                )
                if sysctl_resp is not None:
                    return sysctl_resp
                if argv == ["/usr/bin/xcodebuild", "-version"]:
                    return _completed(argv, stdout="Xcode 27.2\nBuild version 27B123\n")
                if argv == ["/usr/bin/xcrun", "simctl", "list", "runtimes", "--json"]:
                    return _completed(argv, stdout=_SAMPLE_RUNTIMES_JSON)
                raise AssertionError(f"Unexpected cmd: {argv}")

            monkeypatch.setattr(mac_native, "run_bounded", _fake_virtual_mac)
            virtual_driver = MacNativeDriver()
            virtual_manifest = virtual_driver.probe_capabilities()
            assert virtual_manifest.provenance is HardwareProvenance.APPLE_HARDWARE
            assert virtual_driver.provenance is HardwareProvenance.APPLE_HARDWARE
            assert "apple-hardware" in virtual_manifest.labels
            assert "apple-silicon" in virtual_manifest.labels
            assert virtual_manifest.warnings == ()
            virtual_decision = router.select_node(
                [virtual_manifest], RouteRequirements(step=StepKind.SIGN, platform="ios")
            )
            assert virtual_decision.selected_node.node_id == virtual_manifest.node_id

        # (c) Bare-metal Intel Mac (x86_64) -> APPLE_HARDWARE (without apple-silicon label)
        monkeypatch.setattr(mac_native.platform, "machine", lambda: "x86_64")

        def _fake_intel_mac(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            sysctl_resp = _sysctl_apple_hardware_response(
                argv,
                hv_vmm_present="0",
                hw_model="MacBookPro16,1",
                cpu_brand="Intel(R) Core(TM) i9-9880H CPU @ 2.30GHz",
            )
            if sysctl_resp is not None:
                return sysctl_resp
            if argv == ["/usr/bin/xcodebuild", "-version"]:
                return _completed(argv, stdout="Xcode 27.2\nBuild version 27B123\n")
            if argv == ["/usr/bin/xcrun", "simctl", "list", "runtimes", "--json"]:
                return _completed(argv, stdout=_SAMPLE_RUNTIMES_JSON)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_native, "run_bounded", _fake_intel_mac)
        intel_driver = MacNativeDriver()
        intel_manifest = intel_driver.probe_capabilities()
        assert intel_manifest.provenance is HardwareProvenance.APPLE_HARDWARE
        assert intel_driver.provenance is HardwareProvenance.APPLE_HARDWARE
        assert "apple-hardware" in intel_manifest.labels
        assert "apple-silicon" not in intel_manifest.labels
        assert intel_manifest.warnings == ()
        intel_decision = router.select_node(
            [intel_manifest], RouteRequirements(step=StepKind.SIGN, platform="ios")
        )
        assert intel_decision.selected_node.node_id == intel_manifest.node_id

    @pytest.mark.parametrize(
        ("arch", "hv_vmm", "hw_model", "cpu_brand", "expected_prov"),
        [
            (
                "x86_64",
                "1",
                "MacPro7,1",
                "QEMU Virtual CPU version 2.5+",
                HardwareProvenance.LINUX_KVM,
            ),
            (
                "arm64",
                "1",
                "VirtualMac2,1",
                "QEMU Virtual CPU",
                HardwareProvenance.LINUX_KVM,
            ),
            (
                "x86_64",
                "1",
                "MacPro7,1",
                "AMD Ryzen 9 5950X 16-Core Processor",
                HardwareProvenance.EXTERNAL_PROVIDER,
            ),
            (
                "x86_64",
                "0",
                "MacPro7,1",
                "AMD Ryzen 9 5950X 16-Core Processor",
                HardwareProvenance.EXTERNAL_PROVIDER,
            ),
            (
                "x86_64",
                "0",
                "MacPro7,1",
                "Common KVM processor",
                HardwareProvenance.LINUX_KVM,
            ),
            (
                "x86_64",
                "0",
                "MacPro7,1",
                "VIA Nano processor U2250",
                HardwareProvenance.EXTERNAL_PROVIDER,
            ),
            (
                "x86_64",
                "0",
                "MacPro7,1",
                "Virtual CPU @ 2.40GHz",
                HardwareProvenance.EXTERNAL_PROVIDER,
            ),
            (
                "x86_64",
                "1",
                "VMware20,1",
                "Intel(R) Core(TM) i9-9980HK CPU @ 2.40GHz",
                HardwareProvenance.EXTERNAL_PROVIDER,
            ),
            (
                "x86_64",
                "0",
                "Standard PC (Q35 + ICH9, 2009)",
                "Intel(R) Xeon(R) CPU",
                HardwareProvenance.EXTERNAL_PROVIDER,
            ),
            (
                "arm64",
                "0",
                "Mac15,6",
                "",
                HardwareProvenance.EXTERNAL_PROVIDER,
            ),
            (
                "arm64",
                "0",
                "Mac15,6",
                "Intel(R) Core(TM) i9-9880H CPU @ 2.30GHz",
                HardwareProvenance.EXTERNAL_PROVIDER,
            ),
            (
                "x86_64",
                "0",
                "MacBookPro16,1",
                "Apple M3 Pro",
                HardwareProvenance.EXTERNAL_PROVIDER,
            ),
            (
                "x86_64",
                "0",
                "VirtualMac2,1",
                "Intel(R) Core(TM) i9-9880H CPU @ 2.30GHz",
                HardwareProvenance.EXTERNAL_PROVIDER,
            ),
            (
                "arm64",
                "0",
                "VirtualMac2,1",
                "Apple M3 Pro",
                HardwareProvenance.EXTERNAL_PROVIDER,
            ),
            (
                "arm64",
                "1",
                "VirtualMac2,1",
                "Intel(R) Xeon(R) CPU @ 2.50GHz",
                HardwareProvenance.EXTERNAL_PROVIDER,
            ),
            (
                "x86_64",
                "1",
                "VirtualMac2,1",
                "Apple M3",
                HardwareProvenance.EXTERNAL_PROVIDER,
            ),
            (
                "x86_64",
                "1",
                "VirtualMac2,1",
                "Intel(R) Xeon(R) CPU @ 2.50GHz",
                HardwareProvenance.EXTERNAL_PROVIDER,
            ),
            (
                "riscv64",
                "0",
                "Mac15,6",
                "Apple M3 Pro",
                HardwareProvenance.EXTERNAL_PROVIDER,
            ),
        ],
    )
    def test_darwin_provenance_rejects_non_apple_vm_and_blocks_apple_only_steps(
        self,
        monkeypatch: pytest.MonkeyPatch,
        arch: str,
        hv_vmm: str,
        hw_model: str,
        cpu_brand: str,
        expected_prov: HardwareProvenance,
    ) -> None:
        which_map = {
            "xcrun": "/usr/bin/xcrun",
            "xcodebuild": "/usr/bin/xcodebuild",
            "sysctl": "/usr/sbin/sysctl",
        }
        monkeypatch.setattr(mac_native.sys, "platform", "darwin")
        monkeypatch.setattr(mac_native.platform, "machine", lambda: arch)
        monkeypatch.setattr(mac_native.shutil, "which", lambda name: which_map.get(name))

        def _fake_non_apple_vm(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            sysctl_resp = _sysctl_apple_hardware_response(
                argv,
                hv_vmm_present=hv_vmm,
                hw_model=hw_model,
                cpu_brand=cpu_brand,
            )
            if sysctl_resp is not None:
                return sysctl_resp
            if argv == ["/usr/bin/xcodebuild", "-version"]:
                return _completed(argv, stdout="Xcode 27.2\nBuild version 27B123\n")
            if argv == ["/usr/bin/xcrun", "simctl", "list", "runtimes", "--json"]:
                return _completed(argv, stdout=_SAMPLE_RUNTIMES_JSON)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_native, "run_bounded", _fake_non_apple_vm)
        driver = MacNativeDriver()
        manifest = driver.probe_capabilities()

        assert manifest.provenance is expected_prov
        assert driver.provenance is expected_prov
        assert manifest.provenance is not HardwareProvenance.APPLE_HARDWARE
        assert "apple-hardware" not in manifest.labels
        assert "apple-silicon" not in manifest.labels
        assert any("Genuine Apple hardware could not be verified" in w for w in manifest.warnings)

        router = PolicyRouter()
        for protected_step in (
            StepKind.SIGN,
            StepKind.ARCHIVE,
            StepKind.RELEASE,
            StepKind.KMP_LINK,
        ):
            with pytest.raises(PolicyViolationError, match="apple-hardware-only"):
                router.select_node(
                    [manifest], RouteRequirements(step=protected_step, platform="ios")
                )

    def test_darwin_provenance_failed_sysctl_probe_fails_closed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        which_map = {
            "xcrun": "/usr/bin/xcrun",
            "xcodebuild": "/usr/bin/xcodebuild",
            "sysctl": "/usr/sbin/sysctl",
        }
        monkeypatch.setattr(mac_native.sys, "platform", "darwin")
        monkeypatch.setattr(mac_native.platform, "machine", lambda: "arm64")
        monkeypatch.setattr(mac_native.shutil, "which", lambda name: which_map.get(name))

        def _fake_sysctl_fail(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            if argv == ["/usr/sbin/sysctl", "-n", "kern.hv_vmm_present"]:
                return _completed(argv, returncode=1, stderr="sysctl: permission denied")
            if argv == ["/usr/sbin/sysctl", "-n", "hw.model"]:
                return _completed(argv, stdout="Mac15,6\n")
            if argv == ["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"]:
                return _completed(argv, stdout="Apple M3 Pro\n")
            if argv == ["/usr/sbin/sysctl", "-n", "hw.memsize"]:
                return _completed(argv, stdout=f"{32 * 1024**3}\n")
            if argv == ["/usr/bin/xcodebuild", "-version"]:
                return _completed(argv, stdout="Xcode 27.2\nBuild version 27B123\n")
            if argv == ["/usr/bin/xcrun", "simctl", "list", "runtimes", "--json"]:
                return _completed(argv, stdout=_SAMPLE_RUNTIMES_JSON)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_native, "run_bounded", _fake_sysctl_fail)
        driver = MacNativeDriver()
        manifest = driver.probe_capabilities()

        assert manifest.provenance is HardwareProvenance.EXTERNAL_PROVIDER
        assert driver.provenance is HardwareProvenance.EXTERNAL_PROVIDER
        assert "apple-hardware" not in manifest.labels
        assert any("Genuine Apple hardware could not be verified" in w for w in manifest.warnings)
        with pytest.raises(PolicyViolationError, match="apple-hardware-only"):
            PolicyRouter().select_node(
                [manifest], RouteRequirements(step=StepKind.SIGN, platform="ios")
            )

    def test_darwin_degraded_with_failed_discovery_sets_empty_supported_steps(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        which_map = {"xcrun": "/usr/bin/xcrun"}

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            if argv == ["/usr/bin/xcrun", "simctl", "list", "runtimes", "--json"]:
                return _completed(argv, returncode=1, stderr="CoreSimulatorService unavailable")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_native.sys, "platform", "darwin")
        monkeypatch.setattr(mac_native.platform, "machine", lambda: "arm64")
        monkeypatch.setattr(mac_native.shutil, "which", lambda name: which_map.get(name))
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        manifest = MacNativeDriver().probe_capabilities()

        assert manifest.status is NodeStatus.DEGRADED
        assert manifest.supported_steps == ()
        assert manifest.supported_runtimes == ()
        assert any("CoreSimulatorService unavailable" in w for w in manifest.warnings)

    def test_darwin_degraded_with_truncated_runtimes_sets_empty_supported_steps(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        which_map = {"xcrun": "/usr/bin/xcrun"}

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            if argv == ["/usr/bin/xcrun", "simctl", "list", "runtimes", "--json"]:
                return _completed(argv, stdout="[output truncated]\n" + _SAMPLE_RUNTIMES_JSON)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_native.sys, "platform", "darwin")
        monkeypatch.setattr(mac_native.platform, "machine", lambda: "arm64")
        monkeypatch.setattr(mac_native.shutil, "which", lambda name: which_map.get(name))
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        manifest = MacNativeDriver().probe_capabilities()

        assert manifest.status is NodeStatus.DEGRADED
        assert manifest.supported_steps == ()
        assert manifest.supported_runtimes == ()
        assert any("truncated" in w.lower() for w in manifest.warnings)


# ---------------------------------------------------------------------------
# Device lifecycle tests
# ---------------------------------------------------------------------------


class TestDeviceLifecycle:
    def test_ensure_device_reuses_existing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        calls: list[list[str]] = []

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=_devices_json("Shutdown", name="iphone-dev"))
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        spec = DeviceSpec(name="iphone-dev", platform="ios", preset="iPhone 17 Pro")
        result = MacNativeDriver().ensure_device(spec)

        assert result.ok is True
        assert result.action == "ensure-device"
        assert result.device == "iphone-dev"
        assert result.data["created"] is False
        assert result.data["lifecycle_transition"] == "already_exists"
        assert result.data["prior_state"] == "stopped"
        assert result.data["state"] == "Shutdown"
        assert result.data["udid"] == _SAMPLE_UDID
        assert len(calls) == 1

    def test_ensure_device_reports_prior_state_running_for_booted_simulator(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=_devices_json("Booted", name="iphone-dev"))
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        by_name = MacNativeDriver().ensure_device(
            DeviceSpec(name="iphone-dev", platform="ios", preset="iPhone 17 Pro")
        )
        assert by_name.ok is True
        assert by_name.data["prior_state"] == "running"
        assert by_name.data["state"] == "Booted"

        by_udid = MacNativeDriver().ensure_device(
            DeviceSpec(name=_SAMPLE_UDID, platform="ios", preset="iPhone 17 Pro")
        )
        assert by_udid.ok is True
        assert by_udid.data["prior_state"] == "running"
        assert by_udid.data["state"] == "Booted"

    def test_ensure_device_creates_when_missing_with_runtime(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[list[str]] = []

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=json.dumps({"devices": {}}))
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "runtimes"]:
                return _completed(argv, stdout=_SAMPLE_RUNTIMES_JSON)
            if argv[:3] == ["/usr/bin/xcrun", "simctl", "create"]:
                return _completed(argv, stdout=f"{_SAMPLE_UDID_2}\n")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        spec = DeviceSpec(
            name="iphone-ci",
            platform="ios",
            preset="iPhone 17 Pro",
            runtime="iOS 27.2",
        )
        result = MacNativeDriver().ensure_device(spec)

        assert result.ok is True
        assert result.data["created"] is True
        assert result.data["lifecycle_transition"] == "created"
        assert result.data["prior_state"] == "absent"
        assert result.data["state"] == "Shutdown"
        assert result.data["udid"] == _SAMPLE_UDID_2
        assert calls[-1] == [
            "/usr/bin/xcrun",
            "simctl",
            "create",
            "iphone-ci",
            "iPhone 17 Pro",
            "com.apple.CoreSimulator.SimRuntime.iOS-27-2",
        ]

    def test_ensure_device_dry_run_executes_no_subprocesses(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _forbid(*_args: Any, **_kwargs: Any) -> Any:
            raise AssertionError("dry_run must not invoke subprocesses")

        monkeypatch.setattr(mac_native, "run_bounded", _forbid)
        spec = DeviceSpec(name="iphone-dry", platform="ios", preset="iPhone 17 Pro")
        result = MacNativeDriver().ensure_device(spec, dry_run=True)

        assert result.ok is True
        assert result.data["dry_run"] is True
        assert result.data["lifecycle_transition"] == "noop"

    @pytest.mark.parametrize("initial_state", ["Shutdown", "Booted"])
    def test_boot_device_unconditionally_runs_bootstatus_b(
        self, monkeypatch: pytest.MonkeyPatch, initial_state: str
    ) -> None:
        calls: list[list[str]] = []

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=_devices_json(initial_state, name="iphone-dev"))
            if argv == ["/usr/bin/xcrun", "simctl", "boot", _SAMPLE_UDID]:
                return _completed(argv)
            if argv == ["/usr/bin/xcrun", "simctl", "bootstatus", _SAMPLE_UDID, "-b"]:
                return _completed(argv, stdout="Device already booted.\n")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        result = MacNativeDriver().boot_device("iphone-dev")

        assert result.ok is True
        assert result.action == "boot-device"
        assert result.data["udid"] == _SAMPLE_UDID
        assert result.data["bootstatus_verified"] is True
        assert result.data["partial_boot"] is False
        assert ["/usr/bin/xcrun", "simctl", "bootstatus", _SAMPLE_UDID, "-b"] in calls
        if initial_state == "Shutdown":
            assert ["/usr/bin/xcrun", "simctl", "boot", _SAMPLE_UDID] in calls
            assert result.data["already_booted"] is False
            assert result.data["lifecycle_transition"] == "started"
        else:
            assert ["/usr/bin/xcrun", "simctl", "boot", _SAMPLE_UDID] not in calls
            assert result.data["already_booted"] is True
            assert result.data["lifecycle_transition"] == "already_running"

    def test_boot_device_partial_boot_when_bootstatus_exits_nonzero(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[list[str]] = []

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=_devices_json("Shutdown", name="iphone-dev"))
            if argv == ["/usr/bin/xcrun", "simctl", "boot", _SAMPLE_UDID]:
                return _completed(argv)
            if argv == ["/usr/bin/xcrun", "simctl", "bootstatus", _SAMPLE_UDID, "-b"]:
                return _completed(argv, returncode=1, stderr="SpringBoard did not start")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        result = MacNativeDriver().boot_device("iphone-dev")

        assert result.ok is False
        assert result.action == "boot-device"
        assert result.data["udid"] == _SAMPLE_UDID
        assert result.data["lifecycle_transition"] == "partial_boot"
        assert result.data["partial_boot"] is True
        assert result.data["bootstatus_verified"] is False
        assert result.data["exit_code"] == 1
        assert result.data["timed_out"] is False
        assert "SpringBoard did not start" in result.detail
        assert ["/usr/bin/xcrun", "simctl", "boot", _SAMPLE_UDID] in calls

    def test_boot_device_partial_boot_when_bootstatus_times_out(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=_devices_json("Shutdown", name="iphone-dev"))
            if argv == ["/usr/bin/xcrun", "simctl", "boot", _SAMPLE_UDID]:
                return _completed(argv)
            if argv == ["/usr/bin/xcrun", "simctl", "bootstatus", _SAMPLE_UDID, "-b"]:
                raise subprocess.TimeoutExpired(argv, 180.0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        result = MacNativeDriver().boot_device("iphone-dev")

        assert result.ok is False
        assert result.data["udid"] == _SAMPLE_UDID
        assert result.data["lifecycle_transition"] == "partial_boot"
        assert result.data["partial_boot"] is True
        assert result.data["timed_out"] is True
        assert result.data["exit_code"] is None

    def test_boot_device_already_booted_bootstatus_failure_raises_fabric_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=_devices_json("Booted", name="iphone-dev"))
            if argv == ["/usr/bin/xcrun", "simctl", "bootstatus", _SAMPLE_UDID, "-b"]:
                return _completed(argv, returncode=1, stderr="unhealthy")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        with pytest.raises(FabricError, match="failed bootstatus check"):
            MacNativeDriver().boot_device("iphone-dev")

    def test_boot_device_keyboard_interrupt_during_bootstatus_shuts_down_started_simulator(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[list[str]] = []

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=_devices_json("Shutdown", name="iphone-dev"))
            if argv == ["/usr/bin/xcrun", "simctl", "boot", _SAMPLE_UDID]:
                return _completed(argv)
            if argv == ["/usr/bin/xcrun", "simctl", "bootstatus", _SAMPLE_UDID, "-b"]:
                raise KeyboardInterrupt("user cancelled boot wait")
            if argv == ["/usr/bin/xcrun", "simctl", "shutdown", _SAMPLE_UDID]:
                return _completed(argv)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        with pytest.raises(KeyboardInterrupt, match="user cancelled boot wait"):
            MacNativeDriver().boot_device("iphone-dev")

        assert ["/usr/bin/xcrun", "simctl", "boot", _SAMPLE_UDID] in calls
        assert ["/usr/bin/xcrun", "simctl", "shutdown", _SAMPLE_UDID] in calls

    def test_boot_device_keyboard_interrupt_suppresses_secondary_shutdown_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[list[str]] = []

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=_devices_json("Shutdown", name="iphone-dev"))
            if argv == ["/usr/bin/xcrun", "simctl", "boot", _SAMPLE_UDID]:
                return _completed(argv)
            if argv == ["/usr/bin/xcrun", "simctl", "bootstatus", _SAMPLE_UDID, "-b"]:
                raise KeyboardInterrupt("interrupted")
            if argv == ["/usr/bin/xcrun", "simctl", "shutdown", _SAMPLE_UDID]:
                raise OSError("shutdown pipe broken")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        with pytest.raises(KeyboardInterrupt, match="interrupted"):
            MacNativeDriver().boot_device("iphone-dev")

        assert ["/usr/bin/xcrun", "simctl", "shutdown", _SAMPLE_UDID] in calls

    def test_boot_device_keyboard_interrupt_on_already_booted_never_shuts_down(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[list[str]] = []

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=_devices_json("Booted", name="iphone-dev"))
            if argv == ["/usr/bin/xcrun", "simctl", "bootstatus", _SAMPLE_UDID, "-b"]:
                raise KeyboardInterrupt("interrupted on already booted")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        with pytest.raises(KeyboardInterrupt, match="interrupted on already booted"):
            MacNativeDriver().boot_device("iphone-dev")

        assert not any(cmd[:3] == ["/usr/bin/xcrun", "simctl", "shutdown"] for cmd in calls)

    def test_boot_device_last_boot_transition_tracks_interrupted_boot_and_cleanup(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )

        driver = MacNativeDriver()
        assert driver.last_boot_transition is None

        # 1. Already booted when KeyboardInterrupt hits during bootstatus -b ->
        # did_transition=False.
        calls_already: list[list[str]] = []

        def _fake_already_booted(
            argv: list[str], **_kwargs: Any
        ) -> subprocess.CompletedProcess[str]:
            calls_already.append(list(argv))
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=_devices_json("Booted", name="iphone-dev"))
            if argv == ["/usr/bin/xcrun", "simctl", "bootstatus", _SAMPLE_UDID, "-b"]:
                raise KeyboardInterrupt("interrupted already booted")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_native, "run_bounded", _fake_already_booted)
        with pytest.raises(KeyboardInterrupt, match="interrupted already booted"):
            driver.boot_device("iphone-dev")
        assert driver.last_boot_transition == {
            "udid": _SAMPLE_UDID,
            "device": "iphone-dev",
            "prior_state": "running",
            "attempted": False,
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }
        assert not any(cmd[:3] == ["/usr/bin/xcrun", "simctl", "shutdown"] for cmd in calls_already)

        # 1b. list devices showed Shutdown, simctl boot reported "current state: booted",
        # then KeyboardInterrupt hits during bootstatus -b -> did_transition=False.
        calls_race: list[list[str]] = []

        def _fake_boot_race(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls_race.append(list(argv))
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=_devices_json("Shutdown", name="iphone-dev"))
            if argv == ["/usr/bin/xcrun", "simctl", "boot", _SAMPLE_UDID]:
                return _completed(
                    argv,
                    returncode=149,
                    stderr="Unable to boot device in current state: Booted",
                )
            if argv == ["/usr/bin/xcrun", "simctl", "bootstatus", _SAMPLE_UDID, "-b"]:
                raise KeyboardInterrupt("interrupted after boot race")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_native, "run_bounded", _fake_boot_race)
        with pytest.raises(KeyboardInterrupt, match="interrupted after boot race"):
            driver.boot_device("iphone-dev")
        assert driver.last_boot_transition == {
            "udid": _SAMPLE_UDID,
            "device": "iphone-dev",
            "prior_state": "running",
            "attempted": True,
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }
        assert not any(cmd[:3] == ["/usr/bin/xcrun", "simctl", "shutdown"] for cmd in calls_race)

        # 2. did_transition=True during bootstatus -b with shutdown succeeding (rc=0).
        def _fake_shutdown_ok(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=_devices_json("Shutdown", name="iphone-dev"))
            if argv == ["/usr/bin/xcrun", "simctl", "boot", _SAMPLE_UDID]:
                return _completed(argv)
            if argv == ["/usr/bin/xcrun", "simctl", "bootstatus", _SAMPLE_UDID, "-b"]:
                raise KeyboardInterrupt("interrupted with clean shutdown")
            if argv == ["/usr/bin/xcrun", "simctl", "shutdown", _SAMPLE_UDID]:
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_native, "run_bounded", _fake_shutdown_ok)
        with pytest.raises(KeyboardInterrupt, match="interrupted with clean shutdown"):
            driver.boot_device("iphone-dev")
        assert driver.last_boot_transition == {
            "udid": _SAMPLE_UDID,
            "device": "iphone-dev",
            "prior_state": "stopped",
            "attempted": True,
            "did_transition": True,
            "cleanup_attempted": True,
            "cleanup_succeeded": True,
        }

        # 3. did_transition=True during bootstatus -b with shutdown failing (rc=1).
        def _fake_shutdown_rc1(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=_devices_json("Shutdown", name="iphone-dev"))
            if argv == ["/usr/bin/xcrun", "simctl", "boot", _SAMPLE_UDID]:
                return _completed(argv)
            if argv == ["/usr/bin/xcrun", "simctl", "bootstatus", _SAMPLE_UDID, "-b"]:
                raise KeyboardInterrupt("interrupted with failed shutdown rc")
            if argv == ["/usr/bin/xcrun", "simctl", "shutdown", _SAMPLE_UDID]:
                return _completed(argv, returncode=1, stderr="shutdown failed")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_native, "run_bounded", _fake_shutdown_rc1)
        with pytest.raises(KeyboardInterrupt, match="interrupted with failed shutdown rc"):
            driver.boot_device("iphone-dev")
        assert driver.last_boot_transition == {
            "udid": _SAMPLE_UDID,
            "device": "iphone-dev",
            "prior_state": "stopped",
            "attempted": True,
            "did_transition": True,
            "cleanup_attempted": True,
            "cleanup_succeeded": False,
        }

        # 4. did_transition=True during bootstatus -b with shutdown raising OSError.
        def _fake_shutdown_exc(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=_devices_json("Shutdown", name="iphone-dev"))
            if argv == ["/usr/bin/xcrun", "simctl", "boot", _SAMPLE_UDID]:
                return _completed(argv)
            if argv == ["/usr/bin/xcrun", "simctl", "bootstatus", _SAMPLE_UDID, "-b"]:
                raise KeyboardInterrupt("interrupted with shutdown exception")
            if argv == ["/usr/bin/xcrun", "simctl", "shutdown", _SAMPLE_UDID]:
                raise OSError("broken pipe")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_native, "run_bounded", _fake_shutdown_exc)
        with pytest.raises(KeyboardInterrupt, match="interrupted with shutdown exception"):
            driver.boot_device("iphone-dev")
        assert driver.last_boot_transition == {
            "udid": _SAMPLE_UDID,
            "device": "iphone-dev",
            "prior_state": "stopped",
            "attempted": True,
            "did_transition": True,
            "cleanup_attempted": True,
            "cleanup_succeeded": False,
        }

        # 5. KeyboardInterrupt during simctl boot itself does NOT confirm ownership
        # or trigger shutdown (another process may have already booted it).
        calls_during_boot: list[list[str]] = []

        def _fake_interrupt_in_boot(
            argv: list[str], **_kwargs: Any
        ) -> subprocess.CompletedProcess[str]:
            calls_during_boot.append(list(argv))
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=_devices_json("Shutdown", name="iphone-dev"))
            if argv == ["/usr/bin/xcrun", "simctl", "boot", _SAMPLE_UDID]:
                raise KeyboardInterrupt("interrupted inside simctl boot")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_native, "run_bounded", _fake_interrupt_in_boot)
        with pytest.raises(
            KeyboardInterrupt, match="interrupted inside simctl boot"
        ) as interrupted:
            driver.boot_device("iphone-dev")
        assert _SAMPLE_UDID in interrupted.value.__notes__[0]
        assert not any(
            cmd[:3] == ["/usr/bin/xcrun", "simctl", "shutdown"] for cmd in calls_during_boot
        )
        assert driver.last_boot_transition == {
            "udid": _SAMPLE_UDID,
            "device": "iphone-dev",
            "prior_state": "stopped",
            "attempted": True,
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

        # 5b. Timeout during simctl boot also leaves did_transition=False while attempted=True.
        def _fake_timeout_in_boot(
            argv: list[str], **_kwargs: Any
        ) -> subprocess.CompletedProcess[str]:
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=_devices_json("Shutdown", name="iphone-dev"))
            if argv == ["/usr/bin/xcrun", "simctl", "boot", _SAMPLE_UDID]:
                raise subprocess.TimeoutExpired(argv, 60.0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_native, "run_bounded", _fake_timeout_in_boot)
        with pytest.raises(FabricError, match="timed out"):
            driver.boot_device("iphone-dev")
        assert driver.last_boot_transition == {
            "udid": _SAMPLE_UDID,
            "device": "iphone-dev",
            "prior_state": "stopped",
            "attempted": True,
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

        # 6. Next boot_device call resets last_boot_transition upfront.
        dry = driver.boot_device("iphone-dev", dry_run=True)
        assert dry.ok is True
        assert driver.last_boot_transition is None

    def test_boot_device_keyboard_interrupt_during_resolve_device_records_no_transition(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        calls: list[list[str]] = []

        def _fake_interrupt_in_lookup(
            argv: list[str], **_kwargs: Any
        ) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                raise KeyboardInterrupt("interrupted during device lookup")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_native, "run_bounded", _fake_interrupt_in_lookup)

        driver = MacNativeDriver()
        driver.last_boot_transition = {
            "udid": _SAMPLE_UDID,
            "device": "stale-device",
            "prior_state": "stopped",
            "did_transition": True,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

        with pytest.raises(KeyboardInterrupt, match="interrupted during device lookup"):
            driver.boot_device("iphone-dev")

        assert driver.last_boot_transition is not None
        assert driver.last_boot_transition == {
            "udid": None,
            "device": "iphone-dev",
            "prior_state": "unknown",
            "attempted": False,
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }
        assert not any(cmd[:3] == ["/usr/bin/xcrun", "simctl", "boot"] for cmd in calls)
        assert not any(cmd[:3] == ["/usr/bin/xcrun", "simctl", "shutdown"] for cmd in calls)

    def test_apply_topology_interrupt_during_mac_boot_lookup_never_shuts_down(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        which_map = {
            "xcrun": "/usr/bin/xcrun",
            "xcodebuild": "/usr/bin/xcodebuild",
            "sysctl": "/usr/sbin/sysctl",
        }
        existing_shutdown_devices = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                        {
                            "name": "iphone-dev",
                            "udid": _SAMPLE_UDID,
                            "state": "Shutdown",
                            "isAvailable": True,
                            "deviceTypeIdentifier": (
                                "com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro"
                            ),
                        }
                    ]
                }
            }
        )
        calls: list[list[str]] = []
        list_devices_count = 0

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_devices_count
            calls.append(list(argv))
            sysctl_resp = _sysctl_apple_hardware_response(argv)
            if sysctl_resp is not None:
                return sysctl_resp
            if argv == ["/usr/bin/xcodebuild", "-version"]:
                return _completed(argv, stdout="Xcode 27.2\nBuild version 27B123\n")
            if argv == ["/usr/bin/xcrun", "simctl", "list", "runtimes", "--json"]:
                return _completed(argv, stdout=_SAMPLE_RUNTIMES_JSON)
            if argv == ["/usr/bin/xcrun", "simctl", "list", "devices", "--json"]:
                list_devices_count += 1
                if list_devices_count == 1:
                    # ensure_device() observes Shutdown; another process may now boot it.
                    return _completed(argv, stdout=existing_shutdown_devices)
                # boot_device() -> _resolve_device() is interrupted before simctl boot runs.
                raise KeyboardInterrupt("interrupted during boot_device _resolve_device")
            if argv[:3] == ["/usr/bin/xcrun", "simctl", "shutdown"]:
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_native.sys, "platform", "darwin")
        monkeypatch.setattr(mac_native.platform, "machine", lambda: "arm64")
        monkeypatch.setattr(mac_native.os, "cpu_count", lambda: 8)
        monkeypatch.setattr(mac_native.shutil, "which", lambda name: which_map.get(name))
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        driver = MacNativeDriver()
        registry = DriverRegistry()
        registry.register(driver)
        paths = SimboxPaths(home=tmp_path / "simbox-home")
        spec = SimboxProjectSpec(
            project_name="mac-interrupt-check",
            devices=(
                DeviceSpec(
                    name="iphone-dev",
                    platform="ios",
                    preset="iPhone 17 Pro",
                    runtime="iOS 27.2",
                    backend=BackendKind.MAC_NATIVE,
                ),
            ),
        )

        with pytest.raises(
            KeyboardInterrupt, match="interrupted during boot_device _resolve_device"
        ):
            apply_topology(spec, paths=paths, registry=registry)

        assert list_devices_count == 2
        assert driver.last_boot_transition is not None
        assert driver.last_boot_transition == {
            "udid": None,
            "device": _SAMPLE_UDID,
            "prior_state": "unknown",
            "attempted": False,
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }
        assert not any(cmd[:3] == ["/usr/bin/xcrun", "simctl", "boot"] for cmd in calls)
        assert not any(cmd[:3] == ["/usr/bin/xcrun", "simctl", "shutdown"] for cmd in calls)
        assert load_topology_state(paths) == {}

    def test_apply_topology_interrupt_during_simctl_boot_never_shuts_down_external_simulator(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        which_map = {
            "xcrun": "/usr/bin/xcrun",
            "xcodebuild": "/usr/bin/xcodebuild",
            "sysctl": "/usr/sbin/sysctl",
        }
        existing_shutdown_devices = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                        {
                            "name": "iphone-dev",
                            "udid": _SAMPLE_UDID,
                            "state": "Shutdown",
                            "isAvailable": True,
                            "deviceTypeIdentifier": (
                                "com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro"
                            ),
                        }
                    ]
                }
            }
        )
        calls: list[list[str]] = []

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            sysctl_resp = _sysctl_apple_hardware_response(argv)
            if sysctl_resp is not None:
                return sysctl_resp
            if argv == ["/usr/bin/xcodebuild", "-version"]:
                return _completed(argv, stdout="Xcode 27.2\nBuild version 27B123\n")
            if argv == ["/usr/bin/xcrun", "simctl", "list", "runtimes", "--json"]:
                return _completed(argv, stdout=_SAMPLE_RUNTIMES_JSON)
            if argv == ["/usr/bin/xcrun", "simctl", "list", "devices", "--json"]:
                return _completed(argv, stdout=existing_shutdown_devices)
            if argv == ["/usr/bin/xcrun", "simctl", "boot", _SAMPLE_UDID]:
                # Simulate an interrupt before simctl boot returns (e.g. another process
                # booted the simulator just before simctl boot could report "Booted").
                raise KeyboardInterrupt("interrupted during simctl boot")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_native.sys, "platform", "darwin")
        monkeypatch.setattr(mac_native.platform, "machine", lambda: "arm64")
        monkeypatch.setattr(mac_native.os, "cpu_count", lambda: 8)
        monkeypatch.setattr(mac_native.shutil, "which", lambda name: which_map.get(name))
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        driver = MacNativeDriver()
        registry = DriverRegistry()
        registry.register(driver)
        paths = SimboxPaths(home=tmp_path / "simbox-home")
        spec = SimboxProjectSpec(
            project_name="mac-interrupt-boot-race",
            devices=(
                DeviceSpec(
                    name="iphone-dev",
                    platform="ios",
                    preset="iPhone 17 Pro",
                    runtime="iOS 27.2",
                    backend=BackendKind.MAC_NATIVE,
                ),
            ),
        )

        with pytest.raises(KeyboardInterrupt, match="interrupted during simctl boot"):
            apply_topology(spec, paths=paths, registry=registry)

        assert ["/usr/bin/xcrun", "simctl", "boot", _SAMPLE_UDID] in calls
        assert not any(cmd[:3] == ["/usr/bin/xcrun", "simctl", "shutdown"] for cmd in calls)
        assert driver.last_boot_transition == {
            "udid": _SAMPLE_UDID,
            "device": _SAMPLE_UDID,
            "prior_state": "stopped",
            "attempted": True,
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }
        assert load_topology_state(paths) == {}

    def test_stop_device_shuts_down_booted_simulator(self, monkeypatch: pytest.MonkeyPatch) -> None:
        calls: list[list[str]] = []

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=_devices_json("Booted", name="iphone-dev"))
            if argv == ["/usr/bin/xcrun", "simctl", "shutdown", _SAMPLE_UDID]:
                return _completed(argv)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        result = MacNativeDriver().stop_device("iphone-dev")

        assert result.ok is True
        assert result.action == "stop-device"
        assert result.data["udid"] == _SAMPLE_UDID
        assert result.data["already_stopped"] is False
        assert result.data["lifecycle_transition"] == "stopped"
        assert ["/usr/bin/xcrun", "simctl", "shutdown", _SAMPLE_UDID] in calls

    def test_stop_device_idempotent_when_already_shutdown(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[list[str]] = []

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=_devices_json("Shutdown", name="iphone-dev"))
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        result = MacNativeDriver().stop_device("iphone-dev")

        assert result.ok is True
        assert result.data["udid"] == _SAMPLE_UDID
        assert result.data["already_stopped"] is True
        assert result.data["lifecycle_transition"] == "already_stopped"
        assert len(calls) == 1

    def test_stop_device_dry_run_reports_noop_transition(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _forbid(*_args: Any, **_kwargs: Any) -> Any:
            raise AssertionError("dry_run must not invoke subprocesses")

        monkeypatch.setattr(mac_native, "run_bounded", _forbid)
        result = MacNativeDriver().stop_device("iphone-dev", dry_run=True)

        assert result.ok is True
        assert result.data["dry_run"] is True
        assert result.data["lifecycle_transition"] == "noop"

    def test_rejects_option_injection_in_device_name(self) -> None:
        driver = MacNativeDriver()
        with pytest.raises(FabricError, match="must not start with '-'"):
            driver.boot_device("--all")
        with pytest.raises(FabricError, match="control"):
            driver.stop_device("iphone\x00bad")


# ---------------------------------------------------------------------------
# install_app, launch_app, screenshot tests
# ---------------------------------------------------------------------------


class TestAppAndScreenshot:
    def test_install_app_rejects_raw_ipa_with_hint(self, tmp_path: Path) -> None:
        ipa = tmp_path / "Demo.ipa"
        ipa.write_bytes(b"PK\x03\x04")
        driver = MacNativeDriver()

        with pytest.raises(FabricError, match=r"\.ipa") as exc_info:
            driver.install_app(_SAMPLE_UDID, ipa)
        assert exc_info.value.hint is not None
        assert "iOS Simulator" in exc_info.value.hint
        assert ".app" in exc_info.value.hint
        assert "physical-ios" in exc_info.value.hint

    def test_install_app_accepts_app_bundle_directory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        app_bundle = tmp_path / "Demo.app"
        app_bundle.mkdir()
        (app_bundle / "Info.plist").write_text("<plist/>", encoding="utf-8")

        calls: list[list[str]] = []

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            return _completed(argv)

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        result = MacNativeDriver().install_app(_SAMPLE_UDID, app_bundle)

        assert result.ok is True
        assert result.action == "install-app"
        assert calls == [["/usr/bin/xcrun", "simctl", "install", _SAMPLE_UDID, str(app_bundle)]]

    def test_install_app_rejects_nonexistent_app_directory(self, tmp_path: Path) -> None:
        missing = tmp_path / "Missing.app"
        with pytest.raises(FabricError, match="does not exist"):
            MacNativeDriver().install_app(_SAMPLE_UDID, missing)

    def test_launch_app_parses_pid_and_passes_args(self, monkeypatch: pytest.MonkeyPatch) -> None:
        calls: list[list[str]] = []

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            return _completed(argv, stdout="com.example.Demo: 4219\n")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        result = MacNativeDriver().launch_app(
            _SAMPLE_UDID,
            "com.example.Demo",
            args=("-UITestMode", "YES"),
        )

        assert result.ok is True
        assert result.action == "launch-app"
        assert result.data["pid"] == 4219
        assert calls == [
            [
                "/usr/bin/xcrun",
                "simctl",
                "launch",
                _SAMPLE_UDID,
                "com.example.Demo",
                "-UITestMode",
                "YES",
            ]
        ]

    def test_launch_app_rejects_bad_bundle_id(self) -> None:
        driver = MacNativeDriver()
        with pytest.raises(FabricError, match="bundle_id"):
            driver.launch_app(_SAMPLE_UDID, "-com.bad.flag")
        with pytest.raises(FabricError, match="control"):
            driver.launch_app(_SAMPLE_UDID, "com.example.App\n")

    def test_screenshot_captures_to_temp_validates_png_and_atomically_replaces(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        out_path = tmp_path / "shots" / "screen.png"
        png_bytes = _make_valid_png(width=4, height=3)
        captured_cmd: list[str] = []

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            captured_cmd.extend(argv)
            target = Path(argv[-1])
            assert target.name != "-"
            assert target != out_path
            assert target.parent == out_path.parent
            target.write_bytes(png_bytes)
            return _completed(argv)

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        result = MacNativeDriver().screenshot(_SAMPLE_UDID, out_path)

        assert result.ok is True
        assert result.action == "screenshot"
        assert result.data["width"] == 4
        assert result.data["height"] == 3
        assert out_path.read_bytes() == png_bytes
        assert "-" not in captured_cmd
        # Ensure no stray staging temp files remain in destination dir.
        assert [p.name for p in out_path.parent.iterdir()] == ["screen.png"]

    def test_screenshot_rejects_corrupt_png_and_preserves_existing_output(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        shots_dir = tmp_path / "shots"
        shots_dir.mkdir()
        out_path = shots_dir / "existing.png"
        original_png = _make_valid_png(width=2, height=2)
        out_path.write_bytes(original_png)

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            Path(argv[-1]).write_bytes(b"not-a-valid-png-payload")
            return _completed(argv)

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        with pytest.raises(FabricError, match="RFC 2083 PNG validation"):
            MacNativeDriver().screenshot(_SAMPLE_UDID, out_path)

        assert out_path.read_bytes() == original_png
        assert [p.name for p in shots_dir.iterdir()] == ["existing.png"]

    @pytest.mark.parametrize("bad_path", ["bad\x00.png", "bad\n.png", "bad\r.png"])
    def test_screenshot_rejects_nul_cr_lf_before_resolve(self, bad_path: str) -> None:
        with pytest.raises(FabricError, match="NUL, newline, or control"):
            MacNativeDriver().screenshot(_SAMPLE_UDID, Path(bad_path))


# ---------------------------------------------------------------------------
# run_xctest tests
# ---------------------------------------------------------------------------


class TestRunXctest:
    def test_run_xctest_builds_safe_argv_and_returns_bounded_summary(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        xctestrun = tmp_path / "Demo_iphonesimulator27.2-arm64.xctestrun"
        xctestrun.write_text("<plist/>", encoding="utf-8")

        captured: dict[str, Any] = {}

        def _fake_bounded(
            argv: list[str],
            *,
            env: dict[str, str],
            cwd: str | None,
            timeout: float,
            max_bytes: int,
        ) -> subprocess.CompletedProcess[str]:
            captured["argv"] = list(argv)
            captured["env"] = dict(env)
            captured["cwd"] = cwd
            captured["timeout"] = timeout
            captured["max_bytes"] = max_bytes
            return _completed(
                argv,
                returncode=0,
                stdout="Test Suite 'All tests' passed.\n" + ("x" * 10000),
                stderr="",
            )

        monkeypatch.setattr(
            mac_native.shutil,
            "which",
            lambda n: "/usr/bin/xcodebuild" if n == "xcodebuild" else None,
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_bounded)

        result = MacNativeDriver().run_xctest(
            _SAMPLE_UDID,
            xctestrun,
            only_testing=("DemoTests/LoginTests/testSuccess", "DemoTests/HomeTests"),
            timeout=120.0,
        )

        assert result.ok is True
        assert result.action == "run-xctest"
        assert result.data["exit_code"] == 0
        assert result.data["timed_out"] is False
        assert captured["env"]["LC_ALL"] == "C"
        assert captured["timeout"] == 120.0
        assert captured["argv"] == [
            "/usr/bin/xcodebuild",
            "test-without-building",
            "-xctestrun",
            str(xctestrun.resolve()),
            "-destination",
            f"id={_SAMPLE_UDID}",
            "-only-testing:DemoTests/LoginTests/testSuccess",
            "-only-testing:DemoTests/HomeTests",
        ]
        assert len(result.data["stdout"]) <= 4096
        assert result.data["stdout"].startswith("[truncated]\n")

    def test_run_xctest_returns_structured_failure_on_nonzero_exit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        xctestrun = tmp_path / "Demo.xctestrun"
        xctestrun.write_text("<plist/>", encoding="utf-8")

        monkeypatch.setattr(
            mac_native.shutil,
            "which",
            lambda n: "/usr/bin/xcodebuild" if n == "xcodebuild" else None,
        )
        monkeypatch.setattr(
            mac_native,
            "run_bounded",
            lambda argv, **_kwargs: _completed(
                argv, returncode=65, stdout="", stderr="Failing test: testCrash\x1b[0m\n"
            ),
        )

        result = MacNativeDriver().run_xctest(_SAMPLE_UDID, xctestrun)

        assert result.ok is False
        assert result.data["exit_code"] == 65
        assert "testCrash" in result.data["stderr"]
        assert "\x1b" not in result.data["stderr"]

    def test_run_xctest_checks_xcodebuild_existence(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        xctestrun = tmp_path / "Demo.xctestrun"
        xctestrun.write_text("<plist/>", encoding="utf-8")
        monkeypatch.setattr(mac_native.shutil, "which", lambda _n: None)

        with pytest.raises(FabricError, match="xcodebuild"):
            MacNativeDriver().run_xctest(_SAMPLE_UDID, xctestrun)

    @pytest.mark.parametrize(
        "bad_target",
        [
            "-derivedDataPath",
            "--all",
            "Tests/../Other",
            "Tests/Bad\x00Name",
            "Tests/Bad;rm -rf /",
            "",
        ],
    )
    def test_run_xctest_rejects_malicious_only_testing(
        self, tmp_path: Path, bad_target: str
    ) -> None:
        xctestrun = tmp_path / "Demo.xctestrun"
        xctestrun.write_text("<plist/>", encoding="utf-8")
        with pytest.raises(FabricError):
            MacNativeDriver().run_xctest(
                _SAMPLE_UDID,
                xctestrun,
                only_testing=(bad_target,),
            )

    def test_run_xctest_handles_timeout_cleanly(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        xctestrun = tmp_path / "Demo.xctestrun"
        xctestrun.write_text("<plist/>", encoding="utf-8")

        def _raise_timeout(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            raise subprocess.TimeoutExpired(argv, 5.0)

        monkeypatch.setattr(
            mac_native.shutil,
            "which",
            lambda n: "/usr/bin/xcodebuild" if n == "xcodebuild" else None,
        )
        monkeypatch.setattr(mac_native, "run_bounded", _raise_timeout)

        result = MacNativeDriver().run_xctest(_SAMPLE_UDID, xctestrun, timeout=5.0)

        assert result.ok is False
        assert result.data["timed_out"] is True
        assert result.data["exit_code"] is None

    def test_boot_device_with_spaced_display_name_produces_valid_slug(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=_devices_json("Booted", name="iPhone 17 Pro"))
            if argv == ["/usr/bin/xcrun", "simctl", "bootstatus", _SAMPLE_UDID, "-b"]:
                return _completed(argv)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        result = MacNativeDriver().boot_device("iPhone 17 Pro")
        assert result.ok is True
        assert result.device == _SAMPLE_UDID
        assert result.data["device_name"] == "iPhone 17 Pro"
        assert result.data["udid"] == _SAMPLE_UDID
        assert result.data["lifecycle_transition"] == "already_running"


# ---------------------------------------------------------------------------
# Bounded subprocess truncation, ambiguity, and runtime/platform constraints
# ---------------------------------------------------------------------------


class TestBoundedOutputAndResolutionHardening:
    def test_list_devices_rejects_truncated_prefix_json(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        captured_limits: list[int] = []

        def _fake_run(
            argv: list[str], *, max_bytes: int, **_kwargs: Any
        ) -> subprocess.CompletedProcess[str]:
            captured_limits.append(max_bytes)
            return _completed(argv, stdout="[output truncated]\n" + _devices_json())

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        with pytest.raises(FabricError, match="truncated"):
            MacNativeDriver().list_devices()
        assert captured_limits == [4 * 1024 * 1024]

    def test_list_devices_rejects_stdout_truncated_flag(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class _TruncatedProc(subprocess.CompletedProcess[str]):
            stdout_truncated: bool = True

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            return _TruncatedProc(argv, 0, _devices_json(), "")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        with pytest.raises(FabricError, match="truncated"):
            MacNativeDriver().list_devices()

    def test_list_runtimes_rejects_truncated_json(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            return _completed(argv, stdout="[output truncated]\n" + _SAMPLE_RUNTIMES_JSON)

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        with pytest.raises(FabricError, match="truncated"):
            MacNativeDriver().list_runtimes()

    def test_parsers_reject_truncated_marker_directly(self) -> None:
        with pytest.raises(FabricError, match="Truncated JSON"):
            parse_simctl_devices_json("[output truncated]\n" + _devices_json())
        with pytest.raises(FabricError, match="Truncated JSON"):
            parse_simctl_runtimes_json("[output truncated]\n" + _SAMPLE_RUNTIMES_JSON)

    def test_ambiguous_device_name_rejected_listing_all_candidate_udids(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ambiguous_devices = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                        {
                            "name": "iPhone 18 Pro",
                            "udid": _SAMPLE_UDID,
                            "state": "Booted",
                            "isAvailable": True,
                        }
                    ],
                    "com.apple.CoreSimulator.SimRuntime.iOS-26-0": [
                        {
                            "name": "iPhone 18 Pro",
                            "udid": _SAMPLE_UDID_2,
                            "state": "Shutdown",
                            "isAvailable": True,
                        }
                    ],
                }
            }
        )

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=ambiguous_devices)
            if argv == ["/usr/bin/xcrun", "simctl", "boot", _SAMPLE_UDID_2]:
                return _completed(argv)
            if argv == ["/usr/bin/xcrun", "simctl", "bootstatus", _SAMPLE_UDID_2, "-b"]:
                return _completed(argv)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        driver = MacNativeDriver()
        with pytest.raises(FabricError) as exc_info:
            driver.boot_device("iPhone 18 Pro")
        err_msg = str(exc_info.value)
        assert _SAMPLE_UDID in err_msg
        assert _SAMPLE_UDID_2 in err_msg
        assert "iOS-27-2" in err_msg
        assert "iOS-26-0" in err_msg
        assert exc_info.value.hint is not None
        assert "UDID" in exc_info.value.hint

        # Exact canonical UDID lookup succeeds unambiguously even when names collide.
        res = driver.boot_device(_SAMPLE_UDID_2)
        assert res.ok is True
        assert res.data["udid"] == _SAMPLE_UDID_2
        assert res.data["lifecycle_transition"] == "started"

    def test_runtime_resolution_is_platform_constrained(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        watchos_only_runtimes = json.dumps(
            {
                "runtimes": [
                    {
                        "identifier": "com.apple.CoreSimulator.SimRuntime.watchOS-27-2",
                        "name": "watchOS 27.2",
                        "version": "27.2",
                        "buildversion": "27S45",
                        "platform": "watchOS",
                        "isAvailable": True,
                    }
                ]
            }
        )

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "runtimes"]:
                return _completed(argv, stdout=watchos_only_runtimes)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        driver = MacNativeDriver()
        # ios + "27.2" MUST NOT match watchOS 27.2!
        with pytest.raises(FabricError, match="platform 'ios'"):
            driver.ensure_device(
                DeviceSpec(
                    name="iphone-dev",
                    platform="ios",
                    preset="iPhone 17 Pro",
                    runtime="27.2",
                )
            )
        # Even passing a watchOS SimRuntime identifier with platform="ios" MUST be rejected!
        with pytest.raises(FabricError, match="platform 'ios'"):
            driver.ensure_device(
                DeviceSpec(
                    name="iphone-dev",
                    platform="ios",
                    preset="iPhone 17 Pro",
                    runtime="com.apple.CoreSimulator.SimRuntime.watchOS-27-2",
                )
            )

    def test_runtime_resolution_matches_ios_only_and_build_id(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[list[str]] = []

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "runtimes"]:
                return _completed(argv, stdout=_SAMPLE_RUNTIMES_JSON)
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=json.dumps({"devices": {}}))
            if argv[:3] == ["/usr/bin/xcrun", "simctl", "create"]:
                return _completed(argv, stdout=f"{_SAMPLE_UDID_2}\n")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        # With both iOS 27.2 and watchOS 27.2 installed, ios + "27.2" resolves cleanly to iOS-27-2.
        res = MacNativeDriver().ensure_device(
            DeviceSpec(name="iphone-new", platform="ios", preset="iPhone 17 Pro", runtime="27.2")
        )
        assert res.ok is True
        assert res.data["runtime"] == "com.apple.CoreSimulator.SimRuntime.iOS-27-2"

        # Matching by build ID also resolves cleanly.
        res_build = MacNativeDriver().ensure_device(
            DeviceSpec(name="iphone-b", platform="ios", preset="iPhone 17 Pro", runtime="27B123")
        )
        assert res_build.ok is True
        assert res_build.data["runtime"] == "com.apple.CoreSimulator.SimRuntime.iOS-27-2"

    def test_ensure_device_rejects_mismatched_existing_runtime_instead_of_reusing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        existing_on_old_runtime = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-26-0": [
                        {
                            "name": "iphone-dev",
                            "udid": _SAMPLE_UDID,
                            "state": "Shutdown",
                            "isAvailable": True,
                            "deviceTypeIdentifier": (
                                "com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro"
                            ),
                        }
                    ]
                }
            }
        )
        calls: list[list[str]] = []

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "runtimes"]:
                return _completed(argv, stdout=_SAMPLE_RUNTIMES_JSON)
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=existing_on_old_runtime)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        spec = DeviceSpec(
            name="iphone-dev",
            platform="ios",
            preset="iPhone 17 Pro",
            runtime="iOS 27.2",
        )
        with pytest.raises(FabricError, match="mismatched configuration") as exc_info:
            MacNativeDriver().ensure_device(spec)
        assert _SAMPLE_UDID in str(exc_info.value)
        assert "iOS-26-0" in str(exc_info.value)
        assert not any(cmd[:3] == ["/usr/bin/xcrun", "simctl", "create"] for cmd in calls)

    def test_ensure_device_rejects_mismatched_device_type_instead_of_reusing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        existing_ipad = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                        {
                            "name": "iphone-dev",
                            "udid": _SAMPLE_UDID,
                            "state": "Shutdown",
                            "isAvailable": True,
                            "deviceTypeIdentifier": (
                                "com.apple.CoreSimulator.SimDeviceType.iPad-Pro-13-inch-M4"
                            ),
                        }
                    ]
                }
            }
        )

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "runtimes"]:
                return _completed(argv, stdout=_SAMPLE_RUNTIMES_JSON)
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=existing_ipad)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        spec = DeviceSpec(
            name="iphone-dev",
            platform="ios",
            preset="iPhone 17 Pro",
            runtime="iOS 27.2",
        )
        with pytest.raises(FabricError, match="mismatched configuration"):
            MacNativeDriver().ensure_device(spec)

    def test_runtime_resolution_rejects_ambiguous_same_platform_runtimes(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ambiguous_runtimes = json.dumps(
            {
                "runtimes": [
                    {
                        "identifier": "com.apple.CoreSimulator.SimRuntime.iOS-27-2-beta",
                        "name": "iOS 27.2",
                        "version": "27.2",
                        "buildversion": "27B100",
                        "platform": "iOS",
                        "isAvailable": True,
                    },
                    {
                        "identifier": "com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                        "name": "iOS 27.2",
                        "version": "27.2",
                        "buildversion": "27B123",
                        "platform": "iOS",
                        "isAvailable": True,
                    },
                ]
            }
        )

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "runtimes"]:
                return _completed(argv, stdout=ambiguous_runtimes)
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=json.dumps({"devices": {}}))
            if argv[:3] == ["/usr/bin/xcrun", "simctl", "create"]:
                return _completed(argv, stdout=f"{_SAMPLE_UDID_2}\n")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        driver = MacNativeDriver()
        with pytest.raises(FabricError, match="Ambiguous simulator runtime") as exc_info:
            driver.ensure_device(
                DeviceSpec(
                    name="iphone-ambig",
                    platform="ios",
                    preset="iPhone 17 Pro",
                    runtime="27.2",
                )
            )
        assert "27B100" in str(exc_info.value)
        assert "27B123" in str(exc_info.value)

        # Pinning exact build ID resolves unambiguously.
        res = driver.ensure_device(
            DeviceSpec(
                name="iphone-pinned",
                platform="ios",
                preset="iPhone 17 Pro",
                runtime="27B123",
            )
        )
        assert res.ok is True
        assert res.data["runtime"] == "com.apple.CoreSimulator.SimRuntime.iOS-27-2"

    def test_ambiguous_name_rejected_in_stop_and_install_while_udid_succeeds(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ambiguous_devices = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                        {
                            "name": "iPhone 18 Pro",
                            "udid": _SAMPLE_UDID,
                            "state": "Booted",
                            "isAvailable": True,
                        },
                        {
                            "name": "iPhone 18 Pro",
                            "udid": _SAMPLE_UDID_2,
                            "state": "Booted",
                            "isAvailable": True,
                        },
                    ]
                }
            }
        )
        app_bundle = tmp_path / "Demo.app"
        app_bundle.mkdir()

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(argv, stdout=ambiguous_devices)
            if argv[:3] == ["/usr/bin/xcrun", "simctl", "shutdown"]:
                return _completed(argv)
            if argv[:3] == ["/usr/bin/xcrun", "simctl", "install"]:
                return _completed(argv)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        driver = MacNativeDriver()
        with pytest.raises(FabricError, match="Ambiguous") as stop_exc:
            driver.stop_device("iPhone 18 Pro")
        assert _SAMPLE_UDID in str(stop_exc.value)
        assert _SAMPLE_UDID_2 in str(stop_exc.value)

        with pytest.raises(FabricError, match="Ambiguous") as install_exc:
            driver.install_app("iPhone 18 Pro", app_bundle)
        assert _SAMPLE_UDID in str(install_exc.value)
        assert _SAMPLE_UDID_2 in str(install_exc.value)

        stop_res = driver.stop_device(_SAMPLE_UDID)
        assert stop_res.ok is True
        assert stop_res.data["udid"] == _SAMPLE_UDID
        assert stop_res.data["lifecycle_transition"] == "stopped"

        install_res = driver.install_app(_SAMPLE_UDID_2, app_bundle)
        assert install_res.ok is True
        assert install_res.data["udid"] == _SAMPLE_UDID_2

    def test_ensure_device_without_runtime_verifies_created_platform_and_device_type(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[list[str]] = []
        created = False

        created_devices = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                        {
                            "name": "iphone-auto",
                            "udid": _SAMPLE_UDID_2,
                            "state": "Shutdown",
                            "isAvailable": True,
                            "deviceTypeIdentifier": (
                                "com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro"
                            ),
                        }
                    ]
                }
            }
        )

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            nonlocal created
            calls.append(list(argv))
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(
                    argv, stdout=created_devices if created else json.dumps({"devices": {}})
                )
            if argv[:3] == ["/usr/bin/xcrun", "simctl", "create"]:
                created = True
                return _completed(argv, stdout=f"{_SAMPLE_UDID_2}\n")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        result = MacNativeDriver().ensure_device(
            DeviceSpec(name="iphone-auto", platform="ios", preset="iPhone 17 Pro", runtime=None)
        )
        assert result.ok is True
        assert result.data["created"] is True
        assert result.data["udid"] == _SAMPLE_UDID_2
        assert result.data["runtime"] == "com.apple.CoreSimulator.SimRuntime.iOS-27-2"
        assert not any(cmd[:3] == ["/usr/bin/xcrun", "simctl", "delete"] for cmd in calls)

    def test_ensure_device_without_runtime_deletes_mismatched_platform_simulator(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[list[str]] = []
        created = False

        watch_created = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.watchOS-27-2": [
                        {
                            "name": "mismatched-ios",
                            "udid": _SAMPLE_UDID_2,
                            "state": "Shutdown",
                            "isAvailable": True,
                            "deviceTypeIdentifier": (
                                "com.apple.CoreSimulator.SimDeviceType.Apple-Watch-Series-10-46mm"
                            ),
                        }
                    ]
                }
            }
        )

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            nonlocal created
            calls.append(list(argv))
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(
                    argv, stdout=watch_created if created else json.dumps({"devices": {}})
                )
            if argv[:3] == ["/usr/bin/xcrun", "simctl", "create"]:
                created = True
                return _completed(argv, stdout=f"{_SAMPLE_UDID_2}\n")
            if argv == ["/usr/bin/xcrun", "simctl", "delete", _SAMPLE_UDID_2]:
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        spec = DeviceSpec(
            name="mismatched-ios",
            platform="ios",
            preset="Apple Watch Series 10 (46mm)",
            runtime=None,
        )
        with pytest.raises(FabricError, match="does not match requested platform 'ios'"):
            MacNativeDriver().ensure_device(spec)

        assert ["/usr/bin/xcrun", "simctl", "delete", _SAMPLE_UDID_2] in calls

    @pytest.mark.parametrize("nonzero", [False, True])
    def test_ensure_device_without_runtime_deletes_mismatched_device_type_even_if_delete_fails(
        self, monkeypatch: pytest.MonkeyPatch, nonzero: bool
    ) -> None:
        calls: list[list[str]] = []
        created = False

        ipad_created = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                        {
                            "name": "mismatched-preset",
                            "udid": _SAMPLE_UDID_2,
                            "state": "Shutdown",
                            "isAvailable": True,
                            "deviceTypeIdentifier": (
                                "com.apple.CoreSimulator.SimDeviceType.iPad-Pro-13-inch-M4"
                            ),
                        }
                    ]
                }
            }
        )

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            nonlocal created
            calls.append(list(argv))
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                return _completed(
                    argv, stdout=ipad_created if created else json.dumps({"devices": {}})
                )
            if argv[:3] == ["/usr/bin/xcrun", "simctl", "create"]:
                created = True
                return _completed(argv, stdout=f"{_SAMPLE_UDID_2}\n")
            if argv == ["/usr/bin/xcrun", "simctl", "delete", _SAMPLE_UDID_2]:
                # Best-effort delete failure must not mask the primary FabricError.
                if nonzero:
                    return _completed(argv, returncode=1)
                raise OSError("delete failed")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(
            mac_native.shutil, "which", lambda n: "/usr/bin/xcrun" if n == "xcrun" else None
        )
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        spec = DeviceSpec(
            name="mismatched-preset",
            platform="ios",
            preset="iPhone 17 Pro",
            runtime=None,
        )
        with pytest.raises(FabricError, match="does not match requested preset") as failure:
            MacNativeDriver().ensure_device(spec)

        assert "Cleanup failed" in (failure.value.hint or "")
        assert _SAMPLE_UDID_2 in (failure.value.hint or "")
        assert ["/usr/bin/xcrun", "simctl", "delete", _SAMPLE_UDID_2] in calls

    @pytest.mark.parametrize("shutdown_ok", [True, False])
    def test_apply_topology_timed_out_boot_of_newly_created_simulator_triggers_rollback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shutdown_ok: bool
    ) -> None:
        which_map = {
            "xcrun": "/usr/bin/xcrun",
            "xcodebuild": "/usr/bin/xcodebuild",
            "sysctl": "/usr/sbin/sysctl",
        }
        created = False
        booted = False
        calls: list[list[str]] = []

        def _fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            nonlocal created, booted
            calls.append(list(argv))
            if argv[0] == "/usr/sbin/sysctl":
                return _sysctl_apple_hardware_response(argv)
            if argv == ["/usr/bin/xcodebuild", "-version"]:
                return _completed(argv, stdout="Xcode 27.2\nBuild version 27C100\n")
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "runtimes"]:
                return _completed(argv, stdout=_SAMPLE_RUNTIMES_JSON)
            if argv[:4] == ["/usr/bin/xcrun", "simctl", "list", "devices"]:
                if created:
                    state = "Booted" if booted else "Shutdown"
                    return _completed(
                        argv,
                        stdout=_devices_json(state, name="fresh-iphone"),
                    )
                return _completed(argv, stdout=json.dumps({"devices": {}}))
            if argv[:3] == ["/usr/bin/xcrun", "simctl", "create"]:
                created = True
                return _completed(argv, stdout=f"{_SAMPLE_UDID}\n")
            if argv == ["/usr/bin/xcrun", "simctl", "boot", _SAMPLE_UDID]:
                booted = True
                raise subprocess.TimeoutExpired(argv, timeout=30.0)
            if argv == ["/usr/bin/xcrun", "simctl", "shutdown", _SAMPLE_UDID]:
                if not shutdown_ok:
                    return _completed(argv, returncode=1, stderr="simulator still running")
                booted = False
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_native.sys, "platform", "darwin")
        monkeypatch.setattr(mac_native.platform, "machine", lambda: "arm64")
        monkeypatch.setattr(mac_native.shutil, "which", lambda n: which_map.get(n))
        monkeypatch.setattr(mac_native, "run_bounded", _fake_run)

        paths = SimboxPaths(home=tmp_path / "simbox-home")
        driver = MacNativeDriver(paths=paths)
        registry = DriverRegistry()
        registry.register(driver)
        spec = SimboxProjectSpec(
            project_name="fresh-mac-timeout",
            devices=(
                DeviceSpec(
                    name="fresh-iphone",
                    platform="ios",
                    preset="iPhone 17 Pro",
                    runtime="iOS 27.2",
                    backend=BackendKind.MAC_NATIVE,
                ),
            ),
        )

        res = apply_topology(spec, paths=paths, registry=registry, record_provenance=False)
        assert res.ok is False
        assert ["/usr/bin/xcrun", "simctl", "boot", _SAMPLE_UDID] in calls
        shutdowns = [args for args in calls if args[2:3] == ["shutdown"]]
        assert shutdowns == [["/usr/bin/xcrun", "simctl", "shutdown", _SAMPLE_UDID]]
        projects = load_topology_state(paths).get("projects", {})
        if shutdown_ok:
            assert "fresh-mac-timeout" not in projects
        else:
            project = projects["fresh-mac-timeout"]
            assert project["status"] == "degraded"
            assert [item["device_id"] for item in project["devices"]] == [_SAMPLE_UDID]
