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
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    RouteRequirements,
    StepKind,
)
from simbox.fabric.protocol import (
    DriverRegistry,
    reconcile_boot_ownership,
    resolve_boot_transition_record,
)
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


def _stub_engine(monkeypatch: pytest.MonkeyPatch, engine: EngineStatus) -> None:
    monkeypatch.setattr(kvm, "get_engine_status", lambda _paths: engine)
    monkeypatch.setattr(
        kvm,
        "run_process_group_bounded",
        MagicMock(
            return_value=(
                0,
                "Accelerators supported in QEMU binary:\ntcg\nkvm (secure)\n",
                "",
                False,
                False,
            )
        ),
    )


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
    _stub_engine(monkeypatch, engine)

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
        _stub_engine(monkeypatch, engine)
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
    _stub_engine(monkeypatch, engine)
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


class _ConcurrentTransitionFakeDriver:
    node_id = "local-mac-tart-vm"
    backend = BackendKind.MAC_TART_VM
    provenance = HardwareProvenance.APPLE_HARDWARE

    def __init__(
        self,
        *,
        records: dict[str, dict[str, object]] | None = None,
        last_boot_transition: dict[str, object] | None = None,
    ) -> None:
        self._records = dict(records or {})
        self.last_boot_transition = last_boot_transition

    def get_boot_transition(self, op_id: str | None = None) -> dict[str, object] | None:
        if op_id is None:
            return (
                dict(self.last_boot_transition) if self.last_boot_transition is not None else None
            )
        rec = self._records.get(op_id)
        return dict(rec) if rec is not None else None


@pytest.mark.parametrize(
    ("case", "expected"),
    [
        ("embedded_a_over_shared_b", (True, False, False, False)),
        ("embedded_b_over_shared_a", (False, True, False, False)),
        ("op_id_lookup_a_over_shared_b", (True, False, False, False)),
        ("evicted_op_id_uses_result_not_shared_b", (True, False, False, False)),
        ("inline_did_transition_beats_stale_shared", (True, False, False, False)),
        ("scoped_exc_embedded_beats_shared_b", (True, False, False, False)),
        ("scoped_exc_op_id_lookup_beats_shared_b", (True, False, False, False)),
        ("scoped_exc_evicted_op_id_never_borrows_shared_b", (False, False, True, False)),
        ("legacy_shared_cleanup_wins_over_partial_res", (False, False, False, False)),
        ("legacy_shared_wins_for_untagged_exc", (True, False, False, False)),
    ],
)
def test_reconcile_boot_ownership_prefers_operation_scoped_evidence(
    case: str,
    expected: tuple[bool, bool, bool, bool],
) -> None:
    """PR #66 R2 outside-the-diff fix: concurrent boots never borrow another op's ledger."""
    rec_a: dict[str, object] = {
        "op_id": "op-a",
        "device": "vm-a",
        "prior_state": "stopped",
        "did_transition": True,
        "attempted": True,
        "cleanup_succeeded": False,
    }
    rec_b: dict[str, object] = {
        "op_id": "op-b",
        "device": "vm-b",
        "prior_state": "running",
        "did_transition": False,
        "attempted": False,
        "cleanup_succeeded": None,
    }
    drv = _ConcurrentTransitionFakeDriver(
        records={"op-a": rec_a, "op-b": rec_b},
        last_boot_transition=dict(rec_b),
    )

    boot_res: DriverActionResult | None = None
    boot_exc: BaseException | None = None

    if case == "embedded_a_over_shared_b":
        boot_res = DriverActionResult(
            ok=True,
            backend=drv.backend,
            node_id=drv.node_id,
            action="boot-device",
            device="vm-a",
            data={"boot_op_id": "op-a", "boot_transition": dict(rec_a), "did_transition": True},
        )
    elif case == "embedded_b_over_shared_a":
        drv.last_boot_transition = dict(rec_a)
        boot_res = DriverActionResult(
            ok=True,
            backend=drv.backend,
            node_id=drv.node_id,
            action="boot-device",
            device="vm-b",
            data={
                "boot_op_id": "op-b",
                "boot_transition": dict(rec_b),
                "did_transition": False,
                "prior_state": "running",
            },
        )
    elif case == "op_id_lookup_a_over_shared_b":
        boot_res = DriverActionResult(
            ok=True,
            backend=drv.backend,
            node_id=drv.node_id,
            action="boot-device",
            device="vm-a",
            data={"boot_op_id": "op-a"},
        )
    elif case == "evicted_op_id_uses_result_not_shared_b":
        drv._records.pop("op-a", None)
        boot_res = DriverActionResult(
            ok=True,
            backend=drv.backend,
            node_id=drv.node_id,
            action="boot-device",
            device="vm-a",
            data={"boot_op_id": "op-a", "lifecycle_transition": "started"},
        )
    elif case == "inline_did_transition_beats_stale_shared":
        boot_res = DriverActionResult(
            ok=True,
            backend=BackendKind.ANDROID,
            node_id="local-android",
            action="boot-device",
            device="avd-a",
            data={"did_transition": True, "prior_state": "stopped", "cleanup_succeeded": None},
        )
    elif case == "scoped_exc_embedded_beats_shared_b":
        boot_exc = FabricError("vm-a ip timeout")
        object.__setattr__(boot_exc, "boot_op_id", "op-a")
        object.__setattr__(boot_exc, "boot_transition", dict(rec_a))
    elif case == "scoped_exc_op_id_lookup_beats_shared_b":
        boot_exc = FabricError("vm-a ip timeout")
        object.__setattr__(boot_exc, "boot_op_id", "op-a")
    elif case == "scoped_exc_evicted_op_id_never_borrows_shared_b":
        drv._records.pop("op-a", None)
        boot_exc = FabricError("vm-a ip timeout")
        object.__setattr__(boot_exc, "boot_op_id", "op-a")
    elif case == "legacy_shared_cleanup_wins_over_partial_res":
        drv.last_boot_transition = {
            "device": "legacy-sim",
            "prior_state": "stopped",
            "did_transition": True,
            "attempted": True,
            "cleanup_succeeded": True,
        }
        boot_res = DriverActionResult(
            ok=False,
            backend=BackendKind.MAC_NATIVE,
            node_id="local-mac-native",
            action="boot-device",
            device="legacy-sim",
            data={"lifecycle_transition": "partial_boot", "partial_boot": True},
        )
    elif case == "legacy_shared_wins_for_untagged_exc":
        drv.last_boot_transition = {
            "device": "legacy-sim",
            "prior_state": "stopped",
            "did_transition": True,
            "attempted": True,
            "cleanup_succeeded": False,
        }
        boot_exc = KeyboardInterrupt()

    got = reconcile_boot_ownership(
        drv,  # type: ignore[arg-type]
        boot_res=boot_res,
        boot_exc=boot_exc,
        created_by_ensure=False,
    )
    assert got == expected

    # Verify resolve_boot_transition_record never returns op-b's ledger for an op-a request.
    if "op_a" in case or "_a_" in case or "evicted_op_id" in case:
        resolved = resolve_boot_transition_record(
            drv,  # type: ignore[arg-type]
            boot_res=boot_res,
            boot_exc=boot_exc,
        )
        assert resolved is None or resolved.get("op_id") != "op-b"


def test_topology_apply_reconcile_boot_exception_uses_scoped_exception_context(
    tmp_path: Path,
) -> None:
    """Topology rollback retains vm-a on scoped exception despite shared ledger overwrite."""
    spec = parse_project_spec_toml(
        """
schema_version = 1

[project]
name = "tart-exc-demo"

[devices.mac_a]
platform = "macos"
runtime = "macos-26"
preset = "macos-26-base"
"""
    )
    paths = SimboxPaths(home=tmp_path / "home")
    stopped: list[str] = []

    class _ScopedExcDriver:
        node_id = "local-mac-tart-vm"
        backend = BackendKind.MAC_TART_VM
        provenance = HardwareProvenance.APPLE_HARDWARE

        def __init__(self) -> None:
            self.last_boot_transition: dict[str, object] | None = None

        def probe_capabilities(self, *, labels: tuple[str, ...] = ()) -> NodeCapabilityManifest:
            return NodeCapabilityManifest(
                node_id=self.node_id,
                backend=self.backend,
                provenance=self.provenance,
                status=NodeStatus.READY,
                host_os="darwin",
                host_arch="arm64",
                cpu_cores=8,
                memory_gb=16.0,
                supported_platforms=("macos",),
                supported_runtimes=("macos", "macos-26"),
                supported_steps=(StepKind.BOOT,),
                labels=("local",),
                probed_at="2026-12-13T00:00:00Z",
            )

        def list_devices(self) -> list[dict[str, object]]:
            return []

        def ensure_device(
            self,
            device: object,
            *,
            dry_run: bool = False,
        ) -> DriverActionResult:
            dev_name = str(getattr(device, "name", device))
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self.node_id,
                action="ensure-device",
                device=dev_name,
                data={"device_id": dev_name, "created": False, "state": "stopped"},
            )

        def boot_device(
            self,
            device_name: str,
            *,
            preset: str | None = None,
            dry_run: bool = False,
        ) -> DriverActionResult:
            # Simulate concurrent vm-b overwriting shared last_boot_transition with a no-op
            # before vm-a raises with its own operation-scoped boot_transition attached!
            self.last_boot_transition = {
                "op_id": "op-b",
                "device": "vm-b",
                "prior_state": "running",
                "did_transition": False,
                "attempted": False,
                "cleanup_succeeded": None,
            }
            exc = FabricError(f"tart ip timeout for {device_name}")
            object.__setattr__(exc, "boot_op_id", "op-a")
            object.__setattr__(
                exc,
                "boot_transition",
                {
                    "op_id": "op-a",
                    "device": device_name,
                    "prior_state": "stopped",
                    "did_transition": True,
                    "attempted": True,
                    "cleanup_succeeded": False,
                    "tart_identity": "a" * 64,
                },
            )
            raise exc

        def stop_device(
            self,
            device_name: str,
            *,
            dry_run: bool = False,
            expected_tart_identity: str | None = None,
        ) -> DriverActionResult:
            assert expected_tart_identity == "a" * 64
            stopped.append(device_name)
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self.node_id,
                action="stop-device",
                device=device_name,
            )

        def install_app(self, device_name: str, app_path: Path) -> DriverActionResult:
            raise AssertionError("unused")

        def launch_app(
            self, device_name: str, bundle_id: str, args: list[str] | None = None
        ) -> DriverActionResult:
            raise AssertionError("unused")

        def screenshot(self, device_name: str, output_path: Path) -> DriverActionResult:
            raise AssertionError("unused")

    registry = DriverRegistry()
    registry.register(_ScopedExcDriver())  # type: ignore[arg-type]
    apply_res = apply_topology(spec, paths=paths, registry=registry, dry_run=False)
    assert apply_res.ok is False
    # Rollback MUST stop mac_a using vm-a's scoped exception ledger instead of skipping it
    # due to vm-b's did_transition=False shared last_boot_transition!
    assert stopped == ["mac_a"]


@pytest.mark.parametrize(
    ("cleanup_succeeded", "nested_only", "expect_stopped"),
    [
        (True, False, False),
        (True, True, False),
        (False, False, True),
        (None, False, True),
    ],
)
def test_topology_apply_and_reconcile_honor_cleanup_succeeded_on_failed_partial_boot(
    tmp_path: Path,
    cleanup_succeeded: bool | None,
    nested_only: bool,
    expect_stopped: bool,
) -> None:
    """Failed partial boot with cleanup_succeeded=True skips rollback; uncleaned rolls back."""
    spec = parse_project_spec_toml(
        """
schema_version = 1

[project]
name = "tart-cleanup-demo"

[devices.mac_a]
platform = "macos"
runtime = "macos-26"
preset = "macos-26-base"
"""
    )
    paths = SimboxPaths(home=tmp_path / "home")
    stopped: list[str] = []
    returned_boot_results: list[DriverActionResult] = []

    class _PartialBootCleanupDriver:
        node_id = "local-mac-tart-vm"
        backend = BackendKind.MAC_TART_VM
        provenance = HardwareProvenance.APPLE_HARDWARE

        def __init__(self) -> None:
            self.last_boot_transition: dict[str, object] | None = None

        def probe_capabilities(self, *, labels: tuple[str, ...] = ()) -> NodeCapabilityManifest:
            return NodeCapabilityManifest(
                node_id=self.node_id,
                backend=self.backend,
                provenance=self.provenance,
                status=NodeStatus.READY,
                host_os="darwin",
                host_arch="arm64",
                cpu_cores=8,
                memory_gb=16.0,
                supported_platforms=("macos",),
                supported_runtimes=("macos", "macos-26"),
                supported_steps=(StepKind.BOOT,),
                labels=("local",),
                probed_at="2026-12-13T00:00:00Z",
            )

        def list_devices(self) -> list[dict[str, object]]:
            return []

        def ensure_device(self, device: object, *, dry_run: bool = False) -> DriverActionResult:
            dev_name = str(getattr(device, "name", device))
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self.node_id,
                action="ensure-device",
                device=dev_name,
                data={"device_id": dev_name, "created": False, "state": "suspended"},
            )

        def boot_device(
            self,
            device_name: str,
            *,
            preset: str | None = None,
            dry_run: bool = False,
        ) -> DriverActionResult:
            data: dict[str, object] = {
                "device_id": device_name,
                "prior_state": "suspended",
                "lifecycle_transition": "partial_boot",
                "partial_boot": True,
                "cleanup_attempted": True,
                "tart_identity": "a" * 64,
            }
            if nested_only:
                data["boot_transition"] = {
                    "op_id": "op-resume",
                    "device": device_name,
                    "prior_state": "suspended",
                    "did_transition": True,
                    "partial_boot": True,
                    "cleanup_attempted": True,
                    "cleanup_succeeded": cleanup_succeeded,
                }
            else:
                data["cleanup_succeeded"] = cleanup_succeeded
            res = DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self.node_id,
                action="boot-device",
                device=device_name,
                detail="resume child exited early; preserved suspended VM",
                data=data,
            )
            returned_boot_results.append(res)
            return res

        def stop_device(
            self,
            device_name: str,
            *,
            dry_run: bool = False,
            expected_tart_identity: str | None = None,
        ) -> DriverActionResult:
            assert expected_tart_identity == "a" * 64
            stopped.append(device_name)
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self.node_id,
                action="stop-device",
                device=device_name,
            )

        def install_app(self, device_name: str, app_path: Path) -> DriverActionResult:
            raise AssertionError("unused")

        def launch_app(
            self, device_name: str, bundle_id: str, args: list[str] | None = None
        ) -> DriverActionResult:
            raise AssertionError("unused")

        def screenshot(self, device_name: str, output_path: Path) -> DriverActionResult:
            raise AssertionError("unused")

    drv = _PartialBootCleanupDriver()
    registry = DriverRegistry()
    registry.register(drv)  # type: ignore[arg-type]
    apply_res = apply_topology(spec, paths=paths, registry=registry, dry_run=False)
    assert apply_res.ok is False
    assert stopped == (["mac_a"] if expect_stopped else [])
    assert len(returned_boot_results) == 1

    # Verify reconcile_boot_ownership agrees on the EXACT same boot result passed through
    # apply_topology (including nested_only=True boot_transition cleanup records), AND on a
    # flat-only partial_boot result with no did_transition / boot_transition wrapper.
    drv.last_boot_transition = None
    assert reconcile_boot_ownership(
        drv,  # type: ignore[arg-type]
        boot_res=returned_boot_results[0],
        boot_exc=None,
        created_by_ensure=False,
    ) == (expect_stopped, False, False, False)

    flat_control = DriverActionResult(
        ok=False,
        backend=drv.backend,
        node_id=drv.node_id,
        action="boot-device",
        device="mac_a",
        data={
            "lifecycle_transition": "partial_boot",
            "partial_boot": True,
            "cleanup_succeeded": cleanup_succeeded,
        },
    )
    assert reconcile_boot_ownership(
        drv,  # type: ignore[arg-type]
        boot_res=flat_control,
        boot_exc=None,
        created_by_ensure=False,
    ) == (expect_stopped, False, False, False)


@pytest.mark.parametrize("flag_key", ["preserve_saved_state", "published_live"])
def test_reconcile_boot_ownership_suppresses_stop_for_failed_or_interrupted_protected_boots(
    flag_key: str,
) -> None:
    """CR R16 #4 + #5: failed/exceptional boots with preserve_saved_state or published_live
    never claim stop-rollback ownership, while normal ok=True boots retain ownership."""

    class _MinimalDriver:
        def __init__(self) -> None:
            self.last_boot_transition: dict[str, object] | None = None

    drv = _MinimalDriver()
    protected_transition: dict[str, object] = {
        "op_id": "op-prot",
        "did_transition": True,
        "partial_boot": True,
        "attempted": True,
        "cleanup_succeeded": False,
        flag_key: True,
    }
    drv.last_boot_transition = dict(protected_transition)

    # 1) Failed DriverActionResult with nested boot_transition flag -> no stop ownership.
    failed_res = DriverActionResult(
        ok=False,
        backend=BackendKind.MAC_TART_VM,
        node_id="local-mac-tart-vm",
        action="boot-device",
        device="mac_a",
        data={
            "boot_op_id": "op-prot",
            "boot_transition": dict(protected_transition),
            "partial_boot": True,
            "cleanup_succeeded": False,
            flag_key: True,
        },
    )
    assert reconcile_boot_ownership(
        drv,  # type: ignore[arg-type]
        boot_res=failed_res,
        boot_exc=None,
        created_by_ensure=False,
    ) == (False, False, False, False)

    # 2) Flat fallback (no last_boot_transition / did_transition) on failed result -> no stop.
    drv.last_boot_transition = None
    flat_failed = DriverActionResult(
        ok=False,
        backend=BackendKind.MAC_TART_VM,
        node_id="local-mac-tart-vm",
        action="boot-device",
        device="mac_a",
        data={"partial_boot": True, "cleanup_succeeded": False, flag_key: True},
    )
    assert reconcile_boot_ownership(
        drv,  # type: ignore[arg-type]
        boot_res=flat_failed,
        boot_exc=None,
        created_by_ensure=False,
    ) == (False, False, False, False)

    # 3) Escaping exception carrying protected boot_transition -> no stop ownership.
    ki = KeyboardInterrupt("interrupted")
    object.__setattr__(ki, "boot_op_id", "op-prot")
    object.__setattr__(ki, "boot_transition", dict(protected_transition))
    assert reconcile_boot_ownership(
        drv,  # type: ignore[arg-type]
        boot_res=None,
        boot_exc=ki,
        created_by_ensure=False,
    ) == (False, False, False, False)

    # 4) CR R17 #1: outer veto in `boot_res.data` MUST win even when embedded `boot_transition`
    # has `did_transition=True` WITHOUT repeating the veto flag!
    unflagged_transition: dict[str, object] = {
        "op_id": "op-outer-only",
        "did_transition": True,
        "partial_boot": True,
        "attempted": True,
        "cleanup_succeeded": False,
    }
    drv.last_boot_transition = dict(unflagged_transition)
    outer_veto_failed = DriverActionResult(
        ok=False,
        backend=BackendKind.MAC_TART_VM,
        node_id="local-mac-tart-vm",
        action="boot-device",
        device="mac_a",
        data={
            "boot_op_id": "op-outer-only",
            "boot_transition": dict(unflagged_transition),
            "partial_boot": True,
            "cleanup_succeeded": False,
            flag_key: True,
        },
    )
    assert reconcile_boot_ownership(
        drv,  # type: ignore[arg-type]
        boot_res=outer_veto_failed,
        boot_exc=None,
        created_by_ensure=False,
    ) == (False, False, False, False)

    # 5) Inverse control: normal ok=True boot with published_live=True STILL retains ownership!
    ok_transition = {
        "op_id": "op-ok",
        "did_transition": True,
        "partial_boot": False,
        "attempted": True,
        "cleanup_succeeded": None,
        "published_live": True,
    }
    ok_res = DriverActionResult(
        ok=True,
        backend=BackendKind.MAC_TART_VM,
        node_id="local-mac-tart-vm",
        action="boot-device",
        device="mac_a",
        data={
            "boot_op_id": "op-ok",
            "boot_transition": ok_transition,
            "lifecycle_transition": "started",
            "published_live": True,
        },
    )
    assert reconcile_boot_ownership(
        drv,  # type: ignore[arg-type]
        boot_res=ok_res,
        boot_exc=None,
        created_by_ensure=False,
    ) == (True, False, False, False)


@pytest.mark.parametrize("conflict", [True, False])
def test_boot_evidence_reads_one_ownership_snapshot(conflict: bool) -> None:
    from unittest.mock import PropertyMock

    from simbox.fabric.protocol import resolve_boot_evidence
    from simbox.fabric.sweep import _cleanup_booted_devices

    a = "11111111-aaaa-4bbb-8ccc-111111111111"
    b = "22222222-aaaa-4bbb-8ccc-222222222222"
    driver = MagicMock()
    driver.backend = BackendKind.LINUX_X86SIM
    record = PropertyMock(
        side_effect=[{"did_transition": True, "udid": a}, {"did_transition": True, "udid": b}]
    )
    type(driver).last_boot_transition = record
    result = DriverActionResult(
        ok=True,
        backend=driver.backend,
        node_id="worker",
        action="boot-device",
        data={"device_uuid": b if conflict else a.upper()},
    )
    evidence = resolve_boot_evidence(driver, boot_res=result)
    assert record.call_count == 1
    assert evidence.conflicting_identity is conflict
    assert evidence.ownership[0] is not conflict
    if conflict:
        assert evidence.verified_uuid is None and evidence.ownership[2]
    else:
        assert evidence.verified_uuid == a
        assert not _cleanup_booted_devices({("worker", a): (driver, a, True)})
        driver.stop_device.assert_called_once_with(a, by_uuid=True, allow_ambiguous_cli=False)


@pytest.mark.parametrize("embedded", [True, False])
@pytest.mark.parametrize("raised", [True, False])
@pytest.mark.parametrize("record_id", ["op-a", "op-b", None])
def test_mismatched_operation_cannot_authorize_cleanup(
    embedded: bool, raised: bool, record_id: str | None
) -> None:
    from simbox.fabric.protocol import resolve_boot_evidence

    uid = "11111111-aaaa-4bbb-8ccc-111111111111"
    driver = MagicMock()
    record = {"op_id": record_id, "did_transition": True, "device_uuid": uid}
    driver.get_boot_transition.return_value = record
    driver.last_boot_transition = {"op_id": "op-a", "did_transition": True}
    exc = KeyboardInterrupt() if raised else None
    result = None
    if exc is not None:
        object.__setattr__(exc, "boot_op_id", "op-a")
        if embedded:
            object.__setattr__(exc, "boot_transition", record)
    else:
        result = DriverActionResult(
            ok=True,
            backend=BackendKind.LINUX_X86SIM,
            node_id="worker",
            action="boot-device",
            data={
                "boot_op_id": "op-a",
                "lifecycle_transition": "started",
                **({"boot_transition": record} if embedded else {}),
            },
        )
    evidence = resolve_boot_evidence(driver, boot_res=result, boot_exc=exc, created_by_ensure=True)
    if record_id == "op-a":
        assert evidence.ownership[0] and evidence.verified_uuid == uid
    else:
        assert evidence.conflicting_identity and evidence.verified_uuid is None
        assert not evidence.ownership[0] and evidence.ownership[2]
    assert driver.get_boot_transition.call_count == int(not embedded)


@pytest.mark.parametrize("invalid", [None, "", " ", False, 7])
def test_malformed_operation_tag_never_falls_back_to_shared_transition(invalid: object) -> None:
    from simbox.fabric.protocol import resolve_boot_evidence

    driver = MagicMock()
    driver.last_boot_transition = {"op_id": "other", "did_transition": True}
    result = DriverActionResult(
        ok=True,
        backend=BackendKind.LINUX_X86SIM,
        node_id="worker",
        action="boot-device",
        data={"boot_op_id": invalid, "lifecycle_transition": "started"},
    )
    evidence = resolve_boot_evidence(driver, boot_res=result)
    assert evidence.conflicting_identity and not evidence.ownership[0]
    driver.get_boot_transition.assert_not_called()


@pytest.mark.parametrize(
    "case", ["sole", "held", "foreign", "duplicate", "inline", "mesh", "unready", "label"]
)
def test_simulator_boot_evidence_cannot_borrow_a_selector(case: str) -> None:
    from simbox.fabric.protocol import resolve_boot_evidence

    uid = "11111111-aaaa-4bbb-8ccc-111111111111"
    other = "22222222-aaaa-4bbb-8ccc-222222222222"
    if case == "mesh":
        driver = MagicMock(spec=["is_remote_mesh_driver"])
        driver.is_remote_mesh_driver = True
    else:
        driver = MagicMock(spec=[])
    ensure = DriverActionResult(
        ok=True,
        backend=BackendKind.LINUX_X86SIM,
        node_id="worker",
        action="ensure-device",
        data={"udid": uid},
    )
    payload = {
        "sole": {"boot": {"device_uuid": uid.upper()}},
        "held": {"boot_transition": {"udid": uid, "did_transition": True}},
        "foreign": {"boot": {"device_uuid": other}},
        "duplicate": {"device": {"id": other}, "udid": uid},
        "inline": {"boot_op_id": "a", "op_id": "b", "udid": uid},
        "mesh": {
            "boot_op_id": "a",
            "op_id": "job",
            "mesh_op_id": "job",
            "outcome": "ok",
            "boot_transition": {"op_id": "a", "udid": uid, "did_transition": True},
        },
        "unready": {"boot": {"device_uuid": uid, "reached_home": False}},
        "label": {"boot_transition": {"device": uid, "did_transition": True}},
    }[case]
    res = DriverActionResult(
        ok=True,
        backend=BackendKind.LINUX_X86SIM,
        node_id="worker",
        action="boot-device",
        data={"did_transition": True, **payload},
    )
    evidence = resolve_boot_evidence(driver, boot_res=res, ensure_res=ensure)
    if case in {"foreign", "duplicate", "inline"}:
        assert evidence.conflicting_identity and not evidence.ownership[0]
        assert evidence.verified_uuid is None
    else:
        assert not evidence.conflicting_identity and evidence.ownership[0]
        assert evidence.verified_uuid == (None if case == "label" else uid)
        assert evidence.unready is (case == "unready")
