"""Shared cross-driver capability, planning, GPU, CLI-hint, and arch-filter contracts."""

from __future__ import annotations

import json
import re
import shlex
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from simbox.cli import build_parser
from simbox.core.host import HostVulkanGpuProbe, probe_host_vulkan_gpu
from simbox.engine.models import EngineStatus
from simbox.errors import FabricError
from simbox.fabric.drivers import linux_kvm_vm as kvm
from simbox.fabric.drivers import linux_x86sim as native
from simbox.fabric.models import (
    BackendKind,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    RouteRequirements,
    StepKind,
)
from simbox.fabric.protocol import DriverRegistry
from simbox.fabric.router import PolicyRouter
from simbox.fabric.spec import parse_project_spec_toml
from simbox.fabric.topology import apply_topology
from simbox.native.client import NativeSimulatorClient
from simbox.native.models import (
    X86SimGpuReport,
    X86SimInstallStatus,
    X86SimReadiness,
    X86SimRuntime,
)
from simbox.native.parsers import parse_x86sim_runtimes_json
from simbox.paths import SimboxPaths


def _stub_hardware_vulkan_gpu(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        kvm,
        "probe_host_vulkan_gpu",
        lambda: HostVulkanGpuProbe(
            gpu_available=True,
            gpu_name="AMD Radeon Graphics (RADV RENOIR)",
            state="hardware",
        ),
    )


@pytest.mark.parametrize("inventory", ["none", "x86", "arm", "both"])
@pytest.mark.parametrize("runtime", [None, "macOS 26.6", "26B131"])
@pytest.mark.parametrize(
    ("preset", "arch", "compatible"),
    [
        ("macos26-x64", "x86", "macOS 26.6"),
        ("macos27-x64-hybrid", "x86", "26B131"),
        ("macos27-arm64", "arm", "26B131"),
        ("macos26-typo", None, None),
    ],
)
def test_kvm_plan_respects_profile_and_inventory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    inventory: str,
    runtime: str | None,
    preset: str,
    arch: str | None,
    compatible: str | None,
) -> None:
    """A selected KVM target must agree with LinuxKvmVmDriver.ensure_device(dry_run=True)."""
    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr("platform.machine", lambda: "x86_64")
    monkeypatch.setattr("simbox.fabric.drivers.linux_kvm_vm.host_memory_gb", lambda: 32.0)
    monkeypatch.setattr("simbox.fabric.drivers.linux_kvm_vm.host_cpu_cores", lambda: 8)
    _stub_hardware_vulkan_gpu(monkeypatch)

    paths = SimboxPaths(home=tmp_path / "home")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()
    engine = EngineStatus(
        installed=True,
        version="0.9.1",
        tag=None,
        source="fixture",
        engine_root=tmp_path,
        reims_ctl=tmp_path / "reims-ctl",
        qemu_x86_64=tmp_path / "x86" if inventory in ("x86", "both") else None,
        qemu_aarch64=tmp_path / "arm" if inventory in ("arm", "both") else None,
        tools={},
        manifest_path=None,
    )
    monkeypatch.setattr(kvm, "get_engine_status", lambda _paths: engine)

    driver = kvm.LinuxKvmVmDriver(paths=paths, kvm_device=kvm_dev)
    registry = DriverRegistry()
    registry.register(driver)

    document = f"""[project]
name = "contract"
[devices.mac]
platform = "macos"
backend = "linux-kvm-vm"
preset = "{preset}"
"""
    if runtime is not None:
        document += f'runtime = "{runtime}"\n'
    spec = parse_project_spec_toml(document)

    valid = arch is not None and runtime in (None, compatible)
    possible = valid and inventory in (arch, "both")

    try:
        accepted = driver.ensure_device(spec.devices[0], dry_run=True).ok
    except FabricError:
        accepted = False
    assert accepted is valid

    try:
        result = apply_topology(spec, paths=paths, registry=registry, dry_run=True)
    except FabricError:
        planned = False
    else:
        planned = result.ok and any(a.action == "boot" for a in result.plan.actions)

    assert planned is possible, f"driver accepted={accepted}, boot planned={planned}"
    assert not paths.home.exists()


@pytest.mark.parametrize(
    ("inventory", "platform", "expected"),
    [
        ("kvm-x64", "macos", True),
        ("kvm-empty", "macos", False),
        ("x86sim-ios", "ios", True),
        ("x86sim-ios", "ipados", True),
        ("x86sim-ios", "watchos", False),
        ("x86sim-ios", "tvos", False),
        ("x86sim-ios", "visionos", False),
        ("x86sim-blocked", "ios", False),
        ("x86sim-blocked-with-runtime", "ios", False),
        ("x86sim-not-ready", "ios", False),
        ("x86sim-no-runtimes", "ios", False),
        ("x86sim-watchos-missing-platform", "watchos", True),
        ("x86sim-watchos-missing-platform", "ios", False),
        ("x86sim-watchos-missing-platform", "ipados", False),
        ("x86sim-multi", "watchos", True),
        ("x86sim-multi", "tvos", True),
        ("x86sim-multi", "visionos", True),
    ],
)
def test_boot_routing_uses_current_inventory(
    inventory: str,
    platform: str,
    expected: bool,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Boot routing reflects immediately executable local inventory without auto-provisioning."""
    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr("platform.machine", lambda: "x86_64")
    paths = SimboxPaths(home=tmp_path / "home")

    if inventory.startswith("kvm-"):
        _stub_hardware_vulkan_gpu(monkeypatch)
        device = tmp_path / "kvm"
        device.touch()
        engine = EngineStatus(
            installed=True,
            version="0.9.1",
            tag=None,
            source="fixture",
            engine_root=tmp_path,
            reims_ctl=tmp_path / "reims-ctl",
            qemu_x86_64=tmp_path / "qemu-system-x86_64" if inventory == "kvm-x64" else None,
            qemu_aarch64=None,
            tools={},
            manifest_path=None,
        )
        monkeypatch.setattr(kvm, "get_engine_status", lambda _paths: engine)
        manifest = kvm.LinuxKvmVmDriver(paths=paths, kvm_device=device).probe_capabilities()
    else:
        binary = tmp_path / "x86sim"
        blocked = inventory in ("x86sim-blocked", "x86sim-blocked-with-runtime")
        not_ready = inventory == "x86sim-not-ready"
        ready = not blocked and not not_ready
        install = X86SimInstallStatus(installed=True, binary_path=binary, version="0.13.2")
        health = X86SimReadiness(
            binary_path=binary,
            ready=ready,
            host_capable=ready,
            udmabuf_shared=True,
            rootless_darling=ready,
            aot_available=True,
            can_boot_now=not blocked,
            mem_available_mb=8192,
            checks=(),
            boot_blockers=("no runtimes downloaded",) if blocked else (),
        )
        if inventory == "x86sim-watchos-missing-platform":
            raw_json = json.dumps(
                {
                    "schema": 1,
                    "runtimes": [
                        {
                            "build": "24S118",
                            "name": "watchOS 27.2",
                            "gb": 3.2,
                            "downloaded": True,
                        }
                    ],
                }
            )
            runtimes = parse_x86sim_runtimes_json(raw_json)
        elif inventory == "x86sim-multi":
            runtimes = [
                X86SimRuntime(
                    build="24B8117", name="iOS 27.2", size_gb=8.1, platform="ios", downloaded=True
                ),
                X86SimRuntime(
                    build="24S118",
                    name="watchOS 27.2",
                    size_gb=3.2,
                    platform="watchos",
                    downloaded=True,
                ),
                X86SimRuntime(
                    build="24K150", name="tvOS 27.2", size_gb=4.1, platform="tvos", downloaded=True
                ),
                X86SimRuntime(
                    build="24N120",
                    name="visionOS 27.2",
                    size_gb=9.4,
                    platform="xros",
                    downloaded=True,
                ),
            ]
        elif inventory == "x86sim-no-runtimes":
            runtimes = [
                X86SimRuntime(
                    build="24B8117", name="iOS 27.2", size_gb=8.1, platform="ios", downloaded=False
                ),
            ]
        else:
            runtimes = [
                X86SimRuntime(
                    build="24B8117",
                    name="iOS 27.2",
                    size_gb=8.1,
                    platform="ios",
                    downloaded=inventory
                    in ("x86sim-ios", "x86sim-blocked-with-runtime", "x86sim-not-ready"),
                ),
            ]
        monkeypatch.setattr(native, "has_usable_fuse", lambda: False)
        monkeypatch.setattr(native, "get_x86sim_status", lambda _paths: install)
        monkeypatch.setattr(native, "probe_x86sim_readiness", lambda **_kw: health)
        monkeypatch.setattr(
            native, "probe_x86sim_gpu_report", lambda **_kw: X86SimGpuReport(gpus=())
        )
        monkeypatch.setattr(NativeSimulatorClient, "list_runtimes", lambda *_args: runtimes)
        manifest = native.LinuxX86SimDriver(paths=paths).probe_capabilities()

    req = RouteRequirements(step=StepKind.BOOT, platform=platform)
    decision = PolicyRouter().explain_route([manifest], req)
    assert decision["matched"] is expected, (
        manifest.supported_platforms,
        manifest.supported_runtimes,
        manifest.supported_steps,
        decision,
    )


@pytest.mark.parametrize(
    ("action", "command"),
    [
        ("screenshot", "vm screendump"),
        ("screenshot", "iphone screenshot"),
        ("screenshot_no_bridge", "vm screendump"),
        ("screenshot_no_bridge", "vm register"),
        ("install", "iphone install"),
        ("install_no_bridge", "iphone install"),
        ("launch", "iphone launch"),
        ("launch_no_bridge", "iphone launch"),
    ],
)
def test_kvm_driver_suggested_cli_commands_parse(action: str, command: str, tmp_path: Path) -> None:
    """Every suggested CLI hint emitted by LinuxKvmVmDriver parses via build_parser()."""
    driver = kvm.LinuxKvmVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
    output = tmp_path / "screen.png"
    app_bundle = tmp_path / "Demo.app"
    bundle_id = "com.example.demo"

    if action == "screenshot":
        message = driver.screenshot("macos26", output).detail
    elif action == "screenshot_no_bridge":
        message = driver.screenshot("macos26", output, guest_simulator="iphone18").detail
    elif action == "install":
        message = driver.install_app("macos26", app_bundle).detail
    elif action == "install_no_bridge":
        message = driver.install_app("macos26", app_bundle, guest_simulator="iphone18").detail
    elif action == "launch":
        message = driver.launch_app("macos26", bundle_id).detail
    else:
        message = driver.launch_app("macos26", bundle_id, guest_simulator="iphone18").detail

    hint = re.search(rf"'simbox ({command} [^']+)'", message)
    assert hint, f"Missing 'simbox {command} ...' hint in: {message!r}"
    words = shlex.split(hint[1].replace("<udid-or-name>", "iphone18"))
    args = build_parser().parse_args(words)
    if command in ("vm screendump", "iphone screenshot"):
        assert str(args.out) == str(output)
    elif command == "iphone install":
        assert str(args.app_path) == str(app_bundle)
    elif command == "iphone launch":
        assert args.bundle_id == bundle_id


def test_probe_host_vulkan_gpu_classification_and_kvm_gpu_routing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """probe_host_vulkan_gpu classifies hardware, software, unavailable, and unknown stacks."""
    # 1. Hardware GPU (prefers discrete over integrated; detects integrated RADV cleanly).
    radv_output = """Devices:
========
GPU0:
\tapiVersion         = 1.4.354
\tdeviceType         = PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU
\tdeviceName         = AMD Radeon Graphics (RADV RENOIR)
\tdriverName         = radv
GPU1:
\tapiVersion         = 1.4.354
\tdeviceType         = PHYSICAL_DEVICE_TYPE_CPU
\tdeviceName         = llvmpipe (LLVM 19.1.7, 256 bits)
\tdriverName         = llvmpipe
"""
    monkeypatch.setattr("simbox.core.host.shutil.which", lambda _cmd: "/usr/bin/vulkaninfo")
    monkeypatch.setattr(
        "simbox.core.host.subprocess.run",
        lambda *_a, **_kw: subprocess.CompletedProcess(
            ["/usr/bin/vulkaninfo", "--summary"], 0, radv_output, ""
        ),
    )
    hw_probe = probe_host_vulkan_gpu()
    assert hw_probe.gpu_available is True
    assert hw_probe.state == "hardware"
    assert hw_probe.gpu_name == "AMD Radeon Graphics (RADV RENOIR)"
    assert hw_probe.warning is None

    # Prefer discrete GPU when both integrated and discrete hardware GPUs are present.
    dual_gpu_output = """Devices:
========
GPU0:
\tdeviceType = PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU
\tdeviceName = Intel UHD Graphics
\tdriverName = Intel open-source Mesa driver
GPU1:
\tdeviceType = PHYSICAL_DEVICE_TYPE_DISCRETE_GPU
\tdeviceName = NVIDIA GeForce RTX 4090
\tdriverName = NVIDIA
"""
    monkeypatch.setattr(
        "simbox.core.host.subprocess.run",
        lambda *_a, **_kw: subprocess.CompletedProcess(
            ["/usr/bin/vulkaninfo", "--summary"], 0, dual_gpu_output, ""
        ),
    )
    dual_probe = probe_host_vulkan_gpu()
    assert dual_probe.gpu_available is True
    assert dual_probe.gpu_name == "NVIDIA GeForce RTX 4090"

    # 2. Software-only renderer (lavapipe/llvmpipe) -> gpu_available=False, state="software".
    sw_output = """Devices:
========
GPU0:
\tdeviceType = PHYSICAL_DEVICE_TYPE_CPU
\tdeviceName = llvmpipe (LLVM 19.1.7, 256 bits)
\tdriverName = llvmpipe
"""
    monkeypatch.setattr(
        "simbox.core.host.subprocess.run",
        lambda *_a, **_kw: subprocess.CompletedProcess(
            ["/usr/bin/vulkaninfo", "--summary"], 0, sw_output, ""
        ),
    )
    sw_probe = probe_host_vulkan_gpu()
    assert sw_probe.gpu_available is False
    assert sw_probe.state == "software"
    assert sw_probe.gpu_name == "llvmpipe (LLVM 19.1.7, 256 bits)"
    assert sw_probe.warning is not None and "software" in sw_probe.warning.lower()

    # 3. Missing vulkaninfo binary -> state="unknown", no subprocess spawned.
    run_spy = MagicMock(side_effect=AssertionError("must not spawn subprocess"))
    monkeypatch.setattr("simbox.core.host.shutil.which", lambda _cmd: None)
    monkeypatch.setattr("simbox.core.host.subprocess.run", run_spy)
    missing_probe = probe_host_vulkan_gpu()
    assert missing_probe.gpu_available is False
    assert missing_probe.gpu_name is None
    assert missing_probe.state == "unknown"
    run_spy.assert_not_called()

    # 4. Non-zero exit or timeout -> fail-closed state="unknown".
    monkeypatch.setattr("simbox.core.host.shutil.which", lambda _cmd: "/usr/bin/vulkaninfo")
    monkeypatch.setattr(
        "simbox.core.host.subprocess.run",
        lambda *_a, **_kw: subprocess.CompletedProcess(
            ["/usr/bin/vulkaninfo", "--summary"], 1, "", "ERROR: VK_ERROR_INITIALIZATION_FAILED\n"
        ),
    )
    err_probe = probe_host_vulkan_gpu()
    assert err_probe.gpu_available is False
    assert err_probe.state == "unknown"
    assert err_probe.warning is not None and "status 1" in err_probe.warning

    # 5. End-to-end KVM driver -> PolicyRouter(--gpu) routing: matches hardware, rejects software.
    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr("platform.machine", lambda: "x86_64")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()
    engine = EngineStatus(
        installed=True,
        version="0.9.1",
        tag=None,
        source="fixture",
        engine_root=tmp_path,
        reims_ctl=tmp_path / "reims-ctl",
        qemu_x86_64=tmp_path / "qemu-system-x86_64",
        qemu_aarch64=None,
        tools={},
        manifest_path=None,
    )
    monkeypatch.setattr(kvm, "get_engine_status", lambda _paths: engine)
    driver = kvm.LinuxKvmVmDriver(paths=SimboxPaths(home=tmp_path / "home"), kvm_device=kvm_dev)

    monkeypatch.setattr(kvm, "probe_host_vulkan_gpu", lambda: hw_probe)
    hw_manifest = driver.probe_capabilities()
    gpu_req = RouteRequirements(step=StepKind.BOOT, platform="macos", require_gpu=True)
    assert PolicyRouter().explain_route([hw_manifest], gpu_req)["matched"] is True

    monkeypatch.setattr(kvm, "probe_host_vulkan_gpu", lambda: sw_probe)
    sw_manifest = driver.probe_capabilities()
    assert PolicyRouter().explain_route([sw_manifest], gpu_req)["matched"] is False
    non_gpu_req = RouteRequirements(step=StepKind.BOOT, platform="macos", require_gpu=False)
    assert PolicyRouter().explain_route([sw_manifest], non_gpu_req)["matched"] is True


def test_kvm_driver_suggested_cli_commands_parse_with_spaces(tmp_path: Path) -> None:
    """Suggested CLI commands quote simulator names and paths containing spaces safely."""
    driver = kvm.LinuxKvmVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
    spaced_dir = tmp_path / "my apps"
    spaced_out = spaced_dir / "my screen.png"
    spaced_app = spaced_dir / "Demo App.app"
    sim_name = "iPhone 18 Pro"
    bundle_id = "com.example.demo"

    cases = [
        (
            driver.install_app("macos26", spaced_app, guest_simulator=sim_name).detail,
            "iphone install",
            ("device", sim_name),
            ("app_path", str(spaced_app)),
        ),
        (
            driver.launch_app("macos26", bundle_id, guest_simulator=sim_name).detail,
            "iphone launch",
            ("device", sim_name),
            ("bundle_id", bundle_id),
        ),
        (
            driver.screenshot("macos26", spaced_out).detail,
            "vm screendump",
            ("name", "macos26"),
            ("out", str(spaced_out)),
        ),
        (
            driver.screenshot("macos26", spaced_out).detail,
            "iphone screenshot",
            ("name", "macos26"),
            ("out", str(spaced_out)),
        ),
    ]
    parser = build_parser()
    for message, command, first_expect, second_expect in cases:
        hint = re.search(rf"'simbox ({command} [^']+)'", message)
        assert hint, f"Missing 'simbox {command} ...' hint in: {message!r}"
        words = shlex.split(hint[1].replace("<udid-or-name>", "iphone18"))
        args = parser.parse_args(words)
        assert str(getattr(args, first_expect[0])) == first_expect[1]
        assert str(getattr(args, second_expect[0])) == second_expect[1]


def test_probe_host_vulkan_gpu_rejects_incomplete_entry_and_handles_invalid_utf8(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Malformed GPU metadata never qualifies as hardware, and bad UTF-8 never crashes."""
    # 1. Incomplete GPU0 with only apiVersion must fail closed as state="unknown".
    incomplete_output = """Devices:
========
GPU0:
\tapiVersion = 1.4.354
"""
    monkeypatch.setattr("simbox.core.host.shutil.which", lambda _cmd: "/usr/bin/vulkaninfo")
    monkeypatch.setattr(
        "simbox.core.host.subprocess.run",
        lambda *_a, **_kw: subprocess.CompletedProcess(
            ["/usr/bin/vulkaninfo", "--summary"], 0, incomplete_output, ""
        ),
    )
    incomplete_probe = probe_host_vulkan_gpu()
    assert incomplete_probe.gpu_available is False
    assert incomplete_probe.gpu_name is None
    assert incomplete_probe.state == "unknown"

    # 2. Real executable emitting invalid UTF-8 bytes on stderr must not raise UnicodeDecodeError.
    fake_vk = tmp_path / "fake-vulkaninfo"
    fake_vk.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "sys.stderr.buffer.write(b'bad-utf8:\\xff\\xfe\\n')\n"
        "sys.stdout.buffer.write(\n"
        "    b'Devices:\\n========\\nGPU0:\\n\\tdeviceType = PHYSICAL_DEVICE_TYPE_CPU\\n'"
        "    b'\\tdeviceName = llvmpipe\\n'\n"
        ")\n"
        "sys.exit(0)\n",
        encoding="utf-8",
    )
    fake_vk.chmod(0o755)
    monkeypatch.setattr("simbox.core.host.shutil.which", lambda _cmd: str(fake_vk))
    monkeypatch.undo()
    monkeypatch.setattr("simbox.core.host.shutil.which", lambda _cmd: str(fake_vk))
    utf8_probe = probe_host_vulkan_gpu()
    assert utf8_probe.gpu_available is False
    assert utf8_probe.state == "software"
    assert utf8_probe.gpu_name == "llvmpipe"


def test_route_arch_remains_host_cpu_filter() -> None:
    """RouteRequirements.arch / --arch filters node.host_arch, not guest profile arch."""
    x64_host_with_arm_profile = NodeCapabilityManifest(
        node_id="linux-x64-host",
        backend=BackendKind.LINUX_KVM_VM,
        provenance=HardwareProvenance.LINUX_KVM,
        status=NodeStatus.READY,
        host_os="linux",
        host_arch="x86_64",
        cpu_cores=16,
        memory_gb=32.0,
        gpu_available=True,
        gpu_name="RADV",
        kvm_available=True,
        supported_platforms=("macos",),
        supported_runtimes=("macos26-x64", "macos27-arm64", "macOS 27.2.1 (26B131)"),
        supported_steps=(StepKind.BOOT, StepKind.DEV_RUN),
        labels=("local", "linux", "kvm", "gpu"),
    )
    router = PolicyRouter()
    x64_res = router.explain_route(
        [x64_host_with_arm_profile],
        RouteRequirements(step=StepKind.BOOT, platform="macos", required_arch="x86_64"),
    )
    arm_res = router.explain_route(
        [x64_host_with_arm_profile],
        RouteRequirements(step=StepKind.BOOT, platform="macos", required_arch="arm64"),
    )
    assert x64_res["matched"] is True
    assert arm_res["matched"] is False
