"""Host-isolated unit and contract tests for AndroidDriver."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import signal
import socket
import stat
import struct
import subprocess
import sys
import textwrap
import threading
import time
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from simbox._png import parse_and_validate_png_bytes
from simbox.core.host import HostVulkanGpuProbe
from simbox.errors import FabricError
from simbox.fabric.drivers import android as android_mod
from simbox.fabric.drivers.android import (
    ANDROID_SUPPORTED_PLATFORMS,
    ANDROID_SUPPORTED_STEPS,
    AndroidDriver,
    validate_android_launch_target,
)
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    HardwareProvenance,
    NodeStatus,
    PolicyConfig,
    RouteRequirements,
    StepKind,
)
from simbox.fabric.protocol import (
    DriverRegistry,
    SimboxDriver,
    probe_driver_defensively,
    reconcile_boot_ownership,
)
from simbox.fabric.router import PolicyRouter, runtime_matches
from simbox.paths import SimboxPaths


def _make_png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _make_valid_png_with_crlf_in_idat(width: int = 4, height: int = 4) -> bytes:
    """Build a valid RFC 2083 PNG whose IDAT payload literally embeds 0x0d 0x0a bytes."""
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    # Filter byte 0 + RGB pixels containing literal 0x0d 0x0a bytes; zlib level=0 stores
    # raw payload verbatim so 0x0d 0x0a appears directly inside the IDAT stream.
    row = b"\x00" + (b"\x0d\x0a\x7f" * width)
    raw = row * height
    idat_payload = zlib.compress(raw, level=0)
    assert b"\r\n" in idat_payload
    png = (
        b"\x89PNG\r\n\x1a\n"
        + _make_png_chunk(b"IHDR", ihdr_data)
        + _make_png_chunk(b"IDAT", idat_payload)
        + _make_png_chunk(b"IEND", b"")
    )
    parsed, err = parse_and_validate_png_bytes(png)
    assert parsed is not None, f"Test fixture PNG invalid: {err}"
    return png


def _write_exec_script(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    script = f"#!{sys.executable}\n{textwrap.dedent(body).lstrip()}"
    path.write_text(script, encoding="utf-8")
    os.chmod(path, 0o700)
    return path


def _make_complete_system_image(
    sdk_root: Path,
    api: str,
    tag: str,
    abi: str,
    *,
    kernel_file: str = "kernel-ranchu",
) -> Path:
    img_dir = sdk_root / "system-images" / api / tag / abi
    img_dir.mkdir(parents=True, exist_ok=True)
    (img_dir / "source.properties").write_text(f"Pkg.Desc=Android {api}\n", encoding="utf-8")
    (img_dir / "system.img").write_bytes(b"fake-android-system-image")
    (img_dir / "ramdisk.img").write_bytes(b"fake-android-ramdisk-image")
    (img_dir / kernel_file).write_bytes(b"fake-android-kernel-image")
    return img_dir


def _assert_flock_released(lock_path: Path, *, timeout: float = 2.0) -> None:
    """Confirm a child process holding an exclusive flock has exited (no /proc dependency)."""
    deadline = time.monotonic() + timeout
    while True:
        fd = os.open(lock_path, os.O_RDWR)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    pytest.fail(
                        f"Exclusive lock on {lock_path} is still held after process-group kill"
                    )
                time.sleep(0.02)
                continue
            fcntl.flock(fd, fcntl.LOCK_UN)
            return
        finally:
            os.close(fd)


def _cleanup_fake_emulator_pid_file(pid_file: Path) -> None:
    """Terminate and reap any fake emulator child recorded in ``pid_file``."""
    if not pid_file.exists():
        return
    with contextlib.suppress(OSError, ValueError):
        pid = int(pid_file.read_text(encoding="utf-8").strip())
        if pid > 0 and pid != os.getpid():
            with contextlib.suppress(OSError):
                os.killpg(pid, signal.SIGKILL)
            with contextlib.suppress(OSError):
                os.kill(pid, signal.SIGKILL)
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline:
                try:
                    waited_pid, _ = os.waitpid(pid, os.WNOHANG)
                    if waited_pid == pid:
                        break
                except ChildProcessError:
                    break
                time.sleep(0.01)


class _FakeEmulatorConsole:
    """Minimal loopback TCP server speaking the Android Emulator console protocol."""

    def __init__(
        self,
        *,
        avd_name: str,
        auth_token: str | None = None,
        on_kill: Callable[[], None] | None = None,
    ) -> None:
        self.avd_name = avd_name
        self.auth_token = auth_token
        self._on_kill = on_kill
        self.killed = False
        self.commands: list[str] = []
        self._stop = threading.Event()
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self.port: int = int(self._srv.getsockname()[1])
        self.serial: str = f"emulator-{self.port}"
        self._srv.listen(4)
        self._srv.settimeout(0.05)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _addr = self._srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            self._handle_client(conn)

    def _handle_client(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(2.0)
            authed = self.auth_token is None
            if self.auth_token is not None:
                banner = (
                    "Android Console: Authentication required\r\n"
                    "Android Console: type 'auth <auth_token>' to authenticate\r\n"
                    "OK\r\n"
                )
            else:
                banner = "Android Console: type 'help' for a list of commands\r\nOK\r\n"
            with contextlib.suppress(OSError):
                conn.sendall(banner.encode("ascii"))
            buf = b""
            while not self._stop.is_set():
                try:
                    chunk = conn.recv(4096)
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    raw_line, buf = buf.split(b"\n", 1)
                    cmd = raw_line.decode("utf-8", errors="replace").strip()
                    if not cmd:
                        continue
                    self.commands.append(cmd)
                    if cmd.startswith("auth "):
                        supplied = cmd.split(" ", 1)[1].strip()
                        if self.auth_token is not None and supplied == self.auth_token:
                            authed = True
                            conn.sendall(b"OK\r\n")
                        else:
                            conn.sendall(b"KO: authentication failed\r\n")
                    elif not authed:
                        conn.sendall(b"KO: authentication required\r\n")
                    elif cmd == "avd name":
                        conn.sendall(f"{self.avd_name}\r\nOK\r\n".encode())
                    elif cmd == "kill":
                        self.killed = True
                        if self._on_kill is not None:
                            self._on_kill()
                        conn.sendall(b"OK: killing emulator, bye bye\r\n")
                        return
                    else:
                        conn.sendall(b"KO: unknown command\r\n")

    def close(self) -> None:
        self._stop.set()
        with contextlib.suppress(OSError):
            self._srv.close()
        self._thread.join(timeout=2.0)

    def __enter__(self) -> _FakeEmulatorConsole:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def _make_sdk_layout(
    sdk_root: Path,
    *,
    with_adb: bool = True,
    with_emulator: bool = True,
    with_avdmanager: bool = True,
    avdmanager_rel: str = "cmdline-tools/latest/bin/avdmanager",
    adb_script: str | None = None,
    emulator_script: str | None = None,
    avdmanager_script: str | None = None,
    system_images: tuple[tuple[str, str, str], ...] = (),
) -> dict[str, Path]:
    created: dict[str, Path] = {"sdk_root": sdk_root}
    sdk_root.mkdir(parents=True, exist_ok=True)
    if with_adb:
        body = adb_script or "import sys\nsys.exit(0)\n"
        created["adb"] = _write_exec_script(sdk_root / "platform-tools" / "adb", body)
    if with_emulator:
        body = emulator_script or "import sys\nsys.exit(0)\n"
        created["emulator"] = _write_exec_script(sdk_root / "emulator" / "emulator", body)
    if with_avdmanager:
        body = avdmanager_script or "import sys\nsys.exit(0)\n"
        created["avdmanager"] = _write_exec_script(sdk_root / avdmanager_rel, body)
    for api, tag, abi in system_images:
        _make_complete_system_image(sdk_root, api, tag, abi)
    return created


@pytest.fixture(autouse=True)
def _isolate_android_host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Isolate AndroidDriver tests from host SDK, PATH, /dev/kvm, /proc, CPU, and Vulkan."""
    for env_var in (
        "ANDROID_HOME",
        "ANDROID_SDK_ROOT",
        "ANDROID_AVD_HOME",
        "ANDROID_USER_HOME",
    ):
        monkeypatch.delenv(env_var, raising=False)
    monkeypatch.setattr(android_mod, "_DEV_KVM", tmp_path / "_isolated_no_kvm")
    monkeypatch.setattr(android_mod.shutil, "which", lambda _name, path=None: None)
    monkeypatch.setattr(android_mod, "host_cpu_cores", lambda: 8)
    monkeypatch.setattr(android_mod, "host_memory_gb", lambda: 16.0)
    monkeypatch.setattr(
        android_mod,
        "probe_host_vulkan_gpu",
        lambda *, timeout=5.0: HostVulkanGpuProbe(
            gpu_available=False,
            gpu_name="llvmpipe (LLVM 18.1.0, 256 bits)",
            state="software",
            warning="Only software Vulkan renderer detected (llvmpipe).",
        ),
    )
    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr("platform.machine", lambda: "x86_64")


# ---------------------------------------------------------------------------
# Protocol, Identity & Validation Tests
# ---------------------------------------------------------------------------


def test_protocol_conformance_and_identity(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    driver = AndroidDriver(paths=paths)
    assert isinstance(driver, SimboxDriver)
    assert driver.backend is BackendKind.ANDROID
    assert driver.provenance is HardwareProvenance.ANDROID_HOST
    assert driver.node_id == "local-android"

    custom = AndroidDriver(paths=paths, node_id="android-ci-1")
    assert custom.node_id == "android-ci-1"

    registry = DriverRegistry()
    registry.register(driver)
    assert registry.get(BackendKind.ANDROID) is driver


def test_constructor_validation_rejects_bad_arguments(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    with pytest.raises(FabricError):
        AndroidDriver(paths="not-a-paths")  # type: ignore[arg-type]
    with pytest.raises(FabricError):
        AndroidDriver(paths=paths, node_id="-bad")
    with pytest.raises(FabricError):
        AndroidDriver(paths=paths, boot_timeout=True)
    with pytest.raises(FabricError):
        AndroidDriver(paths=paths, stop_timeout=0.0)
    with pytest.raises(FabricError):
        AndroidDriver(paths=paths, poll_interval=float("nan"))
    with pytest.raises(FabricError):
        AndroidDriver(paths=paths, env_overrides={"BAD\x00KEY": "1"})


# ---------------------------------------------------------------------------
# Capability Probing & SDK Discovery Tests
# ---------------------------------------------------------------------------


def test_probe_unsupported_when_adb_or_emulator_missing(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")

    # Neither tool present
    manifest_none = AndroidDriver(paths=paths).probe_capabilities()
    assert manifest_none.status is NodeStatus.UNSUPPORTED
    assert manifest_none.supported_platforms == ()
    assert manifest_none.supported_runtimes == ()
    assert manifest_none.supported_steps == ()
    assert any("adb and emulator" in w for w in manifest_none.warnings)

    # Only adb present (emulator missing)
    sdk_adb_only = tmp_path / "sdk-adb"
    _make_sdk_layout(sdk_adb_only, with_adb=True, with_emulator=False, with_avdmanager=False)
    manifest_no_emu = AndroidDriver(paths=paths, sdk_root=sdk_adb_only).probe_capabilities()
    assert manifest_no_emu.status is NodeStatus.UNSUPPORTED
    assert manifest_no_emu.supported_steps == ()
    assert any("emulator" in w for w in manifest_no_emu.warnings)

    # Only emulator present (adb missing)
    sdk_emu_only = tmp_path / "sdk-emu"
    _make_sdk_layout(sdk_emu_only, with_adb=False, with_emulator=True, with_avdmanager=False)
    manifest_no_adb = AndroidDriver(paths=paths, sdk_root=sdk_emu_only).probe_capabilities()
    assert manifest_no_adb.status is NodeStatus.UNSUPPORTED
    assert manifest_no_adb.supported_steps == ()
    assert any("adb" in w for w in manifest_no_adb.warnings)


def test_probe_sdk_discovery_precedence_and_which_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    sdk_home = tmp_path / "sdk-home"
    sdk_root_env = tmp_path / "sdk-root-env"
    which_bin_dir = tmp_path / "which-bin"

    _make_sdk_layout(
        sdk_home,
        with_adb=True,
        with_emulator=False,
        with_avdmanager=False,
    )
    _make_sdk_layout(
        sdk_root_env,
        with_adb=True,
        with_emulator=True,
        with_avdmanager=True,
        avdmanager_rel="tools/bin/avdmanager",
    )
    which_avdmanager = _write_exec_script(which_bin_dir / "avdmanager", "import sys; sys.exit(0)\n")

    monkeypatch.setenv("ANDROID_HOME", str(sdk_home))
    monkeypatch.setenv("ANDROID_SDK_ROOT", str(sdk_root_env))
    monkeypatch.setattr(
        android_mod.shutil,
        "which",
        lambda name, path=None: str(which_avdmanager) if name == "avdmanager" else None,
    )

    driver = AndroidDriver(paths=paths)
    tools = driver._discover_tools()
    # adb comes from ANDROID_HOME ahead of ANDROID_SDK_ROOT
    assert tools.adb == sdk_home / "platform-tools" / "adb"
    # emulator falls back to ANDROID_SDK_ROOT
    assert tools.emulator == sdk_root_env / "emulator" / "emulator"
    # legacy tools/bin/avdmanager in ANDROID_SDK_ROOT wins over PATH
    assert tools.avdmanager == sdk_root_env / "tools" / "bin" / "avdmanager"

    # When env vars are unset, falls back cleanly to shutil.which
    monkeypatch.delenv("ANDROID_HOME")
    monkeypatch.delenv("ANDROID_SDK_ROOT")
    which_adb = _write_exec_script(which_bin_dir / "adb", "import sys; sys.exit(0)\n")
    which_emu = _write_exec_script(which_bin_dir / "emulator", "import sys; sys.exit(0)\n")
    mapping = {
        "adb": str(which_adb),
        "emulator": str(which_emu),
        "avdmanager": str(which_avdmanager),
    }
    monkeypatch.setattr(android_mod.shutil, "which", lambda name, path=None: mapping.get(name))
    tools_which = AndroidDriver(paths=paths)._discover_tools()
    assert tools_which.adb == which_adb
    assert tools_which.emulator == which_emu
    assert tools_which.avdmanager == which_avdmanager


def test_probe_ready_with_kvm_and_swiftshader_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script="""
            import sys
            if "-accel-check" in sys.argv:
                print("accel:")
                print("0")
                print("KVM (version 12) is installed and usable.")
                print("accel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                print("INFO    | Storing crashdata in: /tmp/emu-crash.db")
                print("Pixel_8_API_35")
                sys.exit(0)
            sys.exit(1)
        """,
        system_images=(
            ("android-35", "google_apis", "x86_64"),
            ("android-34", "default", "x86_64"),
            ("ios-27", "default", "x86_64"),  # Must NEVER be advertised!
        ),
    )
    # Also add an AVD targeting android-33 with verified boot files (no source.properties so it
    # is NOT a creatable SDK image) and a symlink inside system-images (must ignore)
    avd_home = tmp_path / "avds"
    avd_home.mkdir()
    (avd_home / "Pixel_8_API_35.ini").write_text("target=android-33\n", encoding="utf-8")
    avd_33_dir = avd_home / "Pixel_8_API_35.avd"
    avd_33_dir.mkdir()
    (avd_33_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\nimage.sysdir.1=system-images/android-33/\n",
        encoding="utf-8",
    )
    img_33_dir = sdk / "system-images" / "android-33"
    img_33_dir.mkdir(parents=True)
    (img_33_dir / "system.img").write_bytes(b"api33-system")
    (img_33_dir / "ramdisk.img").write_bytes(b"api33-ramdisk")
    (img_33_dir / "kernel-ranchu").write_bytes(b"api33-kernel")
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))
    (sdk / "system-images" / "android-99").symlink_to(tmp_path)

    driver = AndroidDriver(paths=paths, sdk_root=sdk, kvm_device=kvm_dev)
    manifest = driver.probe_capabilities(labels=("team=mobile",))

    assert manifest.status is NodeStatus.READY
    assert manifest.backend is BackendKind.ANDROID
    assert manifest.provenance is HardwareProvenance.ANDROID_HOST
    assert manifest.kvm_available is True
    assert manifest.gpu_available is False
    assert manifest.supported_platforms == ANDROID_SUPPORTED_PLATFORMS == ("android",)
    assert manifest.supported_runtimes == (
        "android-35",
        "android-34",
        "android-33",
        "system-images;android-35;google_apis;x86_64",
        "system-images;android-34;default;x86_64",
    )
    assert all(
        rt.startswith(("android-", "system-images;android-")) for rt in manifest.supported_runtimes
    )
    assert manifest.supported_steps == (
        StepKind.BOOT,
        StepKind.DEV_RUN,
        StepKind.VERIFY,
        StepKind.SWEEP,
    )
    assert "local" in manifest.labels
    assert "kvm" in manifest.labels
    assert "swiftshader" in manifest.labels
    assert "team=mobile" in manifest.labels
    assert any("swiftshader_indirect" in w for w in manifest.warnings)

    # Verify router routes Android jobs to this node and rejects iOS/macOS jobs
    router = PolicyRouter(PolicyConfig())
    decision = router.select_node(
        [manifest],
        RouteRequirements(step=StepKind.BOOT, platform="android", runtime="android-35"),
    )
    assert decision.selected_node.node_id == "local-android"
    with pytest.raises(FabricError):
        router.select_node(
            [manifest],
            RouteRequirements(step=StepKind.BOOT, platform="ios", runtime="iOS 27.2"),
        )


def test_probe_separates_cpu_accel_from_hardware_gpu(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    # Hardware Vulkan GPU IS present, but CPU virtualization (/dev/kvm + accel-check) is NOT.
    monkeypatch.setattr(
        android_mod,
        "probe_host_vulkan_gpu",
        lambda *, timeout=5.0: HostVulkanGpuProbe(
            gpu_available=True,
            gpu_name="NVIDIA GeForce RTX 4090",
            state="hardware",
        ),
    )
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script="""
            import sys
            if "-accel-check" in sys.argv:
                print("accel:")
                print("1")
                print("KVM is required to run this AVD. /dev/kvm is not found.")
                print("accel")
                sys.exit(1)
            if "-list-avds" in sys.argv:
                print("Pixel_8")
                sys.exit(0)
            sys.exit(1)
        """,
    )

    driver = AndroidDriver(paths=paths, sdk_root=sdk, kvm_device=tmp_path / "missing-kvm")
    manifest = driver.probe_capabilities()

    assert manifest.status is NodeStatus.DEGRADED
    assert manifest.gpu_available is True
    assert manifest.gpu_name == "NVIDIA GeForce RTX 4090"
    assert manifest.kvm_available is False
    # Boot-dependent steps MUST be withheld when CPU virtualization acceleration is unavailable
    assert manifest.supported_steps == ()
    assert "gpu" in manifest.labels
    assert "no-accel" in manifest.labels
    assert any("kvm" in w.lower() or "accel" in w.lower() for w in manifest.warnings)

    router = PolicyRouter(PolicyConfig())
    with pytest.raises(FabricError):
        router.select_node(
            [manifest],
            RouteRequirements(step=StepKind.BOOT, platform="android"),
        )


def test_probe_degraded_without_avds_or_system_images(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        with_avdmanager=True,
        emulator_script="""
            import sys
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                sys.exit(0)
            sys.exit(1)
        """,
        system_images=(),
    )

    manifest = AndroidDriver(paths=paths, sdk_root=sdk, kvm_device=kvm_dev).probe_capabilities()
    assert manifest.status is NodeStatus.DEGRADED
    assert manifest.supported_platforms == ("android",)
    assert manifest.supported_runtimes == ()
    assert manifest.supported_steps == ()
    assert any("system images" in w.lower() for w in manifest.warnings)

    # Empty or metadata-only directory MUST NOT be advertised as an installed system image!
    empty_img_dir = sdk / "system-images" / "android-35" / "google_apis" / "x86_64"
    empty_img_dir.mkdir(parents=True)
    manifest_empty = AndroidDriver(
        paths=paths, sdk_root=sdk, kvm_device=kvm_dev
    ).probe_capabilities()
    assert manifest_empty.status is NodeStatus.DEGRADED
    assert manifest_empty.supported_runtimes == ()
    assert manifest_empty.supported_steps == ()

    (empty_img_dir / "source.properties").write_text("Pkg.Desc=Android 35\n", encoding="utf-8")
    manifest_meta_only = AndroidDriver(
        paths=paths, sdk_root=sdk, kvm_device=kvm_dev
    ).probe_capabilities()
    assert manifest_meta_only.status is NodeStatus.DEGRADED
    assert manifest_meta_only.supported_runtimes == ()
    assert manifest_meta_only.supported_steps == ()

    # build.prop is metadata, NOT a bootable emulator image: still DEGRADED with no BOOT!
    (empty_img_dir / "build.prop").write_text("ro.build.version.sdk=35\n", encoding="utf-8")
    manifest_build_prop_only = AndroidDriver(
        paths=paths, sdk_root=sdk, kvm_device=kvm_dev
    ).probe_capabilities()
    assert manifest_build_prop_only.status is NodeStatus.DEGRADED
    assert manifest_build_prop_only.supported_runtimes == ()
    assert manifest_build_prop_only.supported_steps == ()

    # system.img alone without ramdisk.img and kernel is still incomplete -> DEGRADED!
    (empty_img_dir / "system.img").write_bytes(b"img-bytes")
    manifest_partial_img = AndroidDriver(
        paths=paths, sdk_root=sdk, kvm_device=kvm_dev
    ).probe_capabilities()
    assert manifest_partial_img.status is NodeStatus.DEGRADED
    assert manifest_partial_img.supported_runtimes == ()
    assert manifest_partial_img.supported_steps == ()

    # Once a complete bootable layout (system.img + ramdisk.img + kernel) exists -> READY!
    (empty_img_dir / "ramdisk.img").write_bytes(b"ramdisk-bytes")
    (empty_img_dir / "kernel-ranchu").write_bytes(b"kernel-bytes")
    manifest_ready = AndroidDriver(
        paths=paths, sdk_root=sdk, kvm_device=kvm_dev
    ).probe_capabilities()
    assert manifest_ready.status is NodeStatus.READY
    assert manifest_ready.supported_runtimes == (
        "android-35",
        "system-images;android-35;google_apis;x86_64",
    )
    assert manifest_ready.supported_steps == ANDROID_SUPPORTED_STEPS

    # Without avdmanager and without existing AVDs (even with complete system image) -> DEGRADED!
    (sdk / "cmdline-tools" / "latest" / "bin" / "avdmanager").unlink()
    manifest_no_mgr = AndroidDriver(
        paths=paths, sdk_root=sdk, kvm_device=kvm_dev
    ).probe_capabilities()
    assert manifest_no_mgr.status is NodeStatus.DEGRADED
    assert manifest_no_mgr.supported_runtimes == ()
    assert manifest_no_mgr.supported_steps == ()
    assert any("avdmanager" in w.lower() for w in manifest_no_mgr.warnings)


def test_probe_darwin_hvf_and_metal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("sys.platform", "darwin")
    monkeypatch.setattr("platform.machine", lambda: "arm64")
    paths = SimboxPaths(home=tmp_path / "simbox")
    sysctl_ok = _write_exec_script(tmp_path / "bin" / "sysctl", "print('1')\n")
    monkeypatch.setattr(
        android_mod.shutil,
        "which",
        lambda name, path=None: str(sysctl_ok) if name == "sysctl" else None,
    )
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script="""
            import sys
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nHVF 14.0.0 is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                print("Pixel_Arm64")
                sys.exit(0)
            sys.exit(1)
        """,
        system_images=(("android-35", "google_apis", "arm64-v8a"),),
    )

    manifest = AndroidDriver(paths=paths, sdk_root=sdk).probe_capabilities()
    assert manifest.status is NodeStatus.READY
    assert manifest.gpu_available is True
    assert manifest.gpu_name == "Apple Silicon Metal"
    assert manifest.kvm_available is False
    assert "hvf" in manifest.labels

    # When kern.hv_support == 0 -> DEGRADED
    sysctl_off = _write_exec_script(tmp_path / "bin" / "sysctl_off", "print('0')\n")
    monkeypatch.setattr(
        android_mod.shutil,
        "which",
        lambda name, path=None: str(sysctl_off) if name == "sysctl" else None,
    )
    manifest_no_hvf = AndroidDriver(paths=paths, sdk_root=sdk).probe_capabilities()
    assert manifest_no_hvf.status is NodeStatus.DEGRADED
    assert any("hypervisor" in w.lower() or "hvf" in w.lower() for w in manifest_no_hvf.warnings)


def test_probe_deadline_expired_and_mid_probe_timeout(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script="""
            import sys, time
            time.sleep(5.0)
            sys.exit(0)
        """,
    )
    driver = AndroidDriver(paths=paths, sdk_root=sdk)

    # Already expired deadline returns clean OFFLINE immediately
    past = driver.probe_capabilities(deadline=time.monotonic() - 1.0)
    assert past.status is NodeStatus.OFFLINE
    assert past.supported_steps == ()
    assert past.supported_platforms == ()
    assert any("timed out" in w.lower() for w in past.warnings)

    # Short deadline propagates into slow emulator subprocess and returns OFFLINE cleanly
    started = time.monotonic()
    timed_out = driver.probe_capabilities(deadline=time.monotonic() + 0.15)
    elapsed = time.monotonic() - started
    assert timed_out.status is NodeStatus.OFFLINE
    assert timed_out.supported_steps == ()
    assert elapsed < 3.0

    # probe_driver_defensively forwards deadline cleanly
    via_defensive = probe_driver_defensively(driver, deadline=time.monotonic() + 0.15)
    assert via_defensive.status is NodeStatus.OFFLINE

    # Invalid deadlines rejected cleanly
    for bad in (True, float("nan"), float("inf"), 10**5000, "soon"):
        with pytest.raises(FabricError):
            driver.probe_capabilities(deadline=bad)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Serial -> AVD Resolution & list_devices Tests
# ---------------------------------------------------------------------------


def test_list_devices_merges_avds_and_live_serial_states(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script="""
            import sys
            if "-list-avds" in sys.argv:
                print("avd_running")
                print("avd_booting")
                print("avd_stopped")
                print("avd_offline")
                print("avd_unauth")
                sys.exit(0)
            sys.exit(1)
        """,
        adb_script="""
            import sys
            args = sys.argv[1:]
            if args == ["devices", "-l"]:
                print("* daemon not running; starting now at tcp:5037")
                print("* daemon started successfully")
                print("List of devices attached")
                print("R5CR999999             device usb:1-1 model:Pixel_9 transport_id:1")
                print("emulator-5554          device model:sdk_gphone64_x86_64 transport_id:2")
                print("emulator-5556          device model:sdk_gphone64_x86_64 transport_id:3")
                print("emulator-5558          offline transport_id:4")
                print("emulator-5560          unauthorized transport_id:5")
                sys.exit(0)
            if args[:1] == ["-s"] and args[2:] == ["emu", "avd", "name"]:
                names = {
                    "emulator-5554": "avd_running\\r\\nOK\\r\\n",
                    "emulator-5556": "avd_booting\\nOK\\n",
                    "emulator-5558": "avd_offline\\nOK\\n",
                    "emulator-5560": "avd_unauth\\nOK\\n",
                }
                sys.stdout.write(names[args[1]])
                sys.exit(0)
            if args[:1] == ["-s"] and args[2:] == ["shell", "getprop", "sys.boot_completed"]:
                print("1" if args[1] == "emulator-5554" else "")
                sys.exit(0)
            sys.exit(1)
        """,
    )

    devices = AndroidDriver(paths=paths, sdk_root=sdk).list_devices()
    by_name = {d["name"]: d for d in devices}
    assert set(by_name) == {
        "avd_running",
        "avd_booting",
        "avd_stopped",
        "avd_offline",
        "avd_unauth",
    }

    assert by_name["avd_running"]["device_id"] == "avd_running"
    assert by_name["avd_running"]["serial"] == "emulator-5554"
    assert by_name["avd_running"]["state"] == "running"
    assert by_name["avd_running"]["platform"] == "android"

    assert by_name["avd_booting"]["serial"] == "emulator-5556"
    assert by_name["avd_booting"]["state"] == "booting"

    assert by_name["avd_stopped"]["serial"] is None
    assert by_name["avd_stopped"]["state"] == "stopped"

    assert by_name["avd_offline"]["serial"] == "emulator-5558"
    assert by_name["avd_offline"]["state"] == "offline"

    assert by_name["avd_unauth"]["serial"] == "emulator-5560"
    assert by_name["avd_unauth"]["state"] == "unauthorized"


def test_serial_resolution_rejects_ambiguous_offline_unauthorized_and_never_falls_back(
    tmp_path: Path,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK\x03\x04fake-apk")

    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script=(
            "import sys; print('dup_avd'); print('off_avd'); "
            "print('unauth_avd'); print('missing_avd')"
        ),
        adb_script="""
            import sys
            args = sys.argv[1:]
            if args == ["devices", "-l"]:
                print("List of devices attached")
                print("R5CR_USB_ONLY          device transport_id:1")
                print("emulator-5554          device transport_id:2")
                print("emulator-5556          device transport_id:3")
                print("emulator-5558          offline transport_id:4")
                print("emulator-5560          unauthorized transport_id:5")
                print("emulator-5562          device transport_id:6")
                sys.exit(0)
            if args[:1] == ["-s"] and args[2:] == ["emu", "avd", "name"]:
                names = {
                    "emulator-5554": "dup_avd\\nOK\\n",
                    "emulator-5556": "dup_avd\\nOK\\n",
                    "emulator-5558": "off_avd\\nOK\\n",
                    "emulator-5560": "unauth_avd\\nOK\\n",
                    "emulator-5562": "other_avd\\nOK\\n",
                }
                sys.stdout.write(names[args[1]])
                sys.exit(0)
            sys.exit(1)
        """,
    )
    driver = AndroidDriver(paths=paths, sdk_root=sdk)

    # Ambiguous duplicate serials rejected everywhere
    dup_install = driver.install_app("dup_avd", apk)
    assert dup_install.ok is False
    assert "ambiguous" in dup_install.detail.lower()
    dup_boot = driver.boot_device("dup_avd")
    assert dup_boot.ok is False
    assert "ambiguous" in dup_boot.detail.lower()
    dup_stop = driver.stop_device("dup_avd")
    assert dup_stop.ok is False
    assert "ambiguous" in dup_stop.detail.lower()

    # Offline device rejected
    off_launch = driver.launch_app("off_avd", "com.example.app")
    assert off_launch.ok is False
    assert "offline" in off_launch.detail.lower()
    assert driver.boot_device("off_avd").ok is False
    assert driver.stop_device("off_avd").ok is False

    # Unauthorized device rejected
    unauth_shot = driver.screenshot("unauth_avd", tmp_path / "out.png")
    assert unauth_shot.ok is False
    assert "unauthorized" in unauth_shot.detail.lower()
    assert driver.boot_device("unauth_avd").ok is False
    assert driver.stop_device("unauth_avd").ok is False

    # NEVER falls back to first attached ADB device (USB or other_avd)
    missing_launch = driver.launch_app("missing_avd", "com.example.app")
    assert missing_launch.ok is False
    assert "not running" in missing_launch.detail.lower()


# ---------------------------------------------------------------------------
# ensure_device Tests
# ---------------------------------------------------------------------------


def test_ensure_device_creates_avd_with_non_interactive_stdin_and_runtime_match(
    tmp_path: Path,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    record_file = tmp_path / "avdmanager_call.json"
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script="import sys; sys.exit(0)\n",
        avdmanager_script=f"""
            import json, pathlib, sys
            stdin_data = sys.stdin.read()
            pathlib.Path({str(record_file)!r}).write_text(
                json.dumps({{"argv": sys.argv[1:], "stdin": stdin_data}}),
                encoding="utf-8",
            )
            print("Auto-selecting single ABI x86_64")
            sys.exit(0)
        """,
        system_images=(
            ("android-35", "google_apis", "x86_64"),
            ("android-35", "google_apis", "arm64-v8a"),
            ("android-34", "default", "x86_64"),
        ),
    )
    driver = AndroidDriver(paths=paths, sdk_root=sdk)

    # Non-android platform rejected upfront with FabricError
    ios_spec = DeviceSpec(name="iphone-dev", platform="ios", preset="iphone-16")
    with pytest.raises(FabricError):
        driver.ensure_device(ios_spec)

    # Dry-run executes nothing
    spec = DeviceSpec(name="pixel-34", platform="android", preset="pixel_8", runtime="android-34")
    dry = driver.ensure_device(spec, dry_run=True)
    assert dry.ok is True
    assert dry.data["dry_run"] is True
    assert not record_file.exists()

    # Live creation selects matching android-34 x86_64 package and feeds "no\n"
    res = driver.ensure_device(spec)
    assert res.ok is True
    assert res.data["created"] is True
    assert res.data["device_id"] == "pixel-34"
    assert res.data["package"] == "system-images;android-34;default;x86_64"

    recorded = json.loads(record_file.read_text(encoding="utf-8"))
    assert "--force" not in recorded["argv"]
    assert recorded["argv"] == [
        "create",
        "avd",
        "-n",
        "pixel-34",
        "-k",
        "system-images;android-34;default;x86_64",
        "--device",
        "pixel_8",
    ]
    assert recorded["stdin"] == "no\n"
    lock_file = paths.home / "android" / "avd-create.lock"
    assert lock_file.is_file()
    assert stat.S_IMODE(os.stat(lock_file).st_mode) == 0o600

    # Uninstalled runtime fails cleanly
    missing_rt = DeviceSpec(
        name="pixel-99", platform="android", preset="pixel_8", runtime="android-99"
    )
    miss_res = driver.ensure_device(missing_rt)
    assert miss_res.ok is False
    assert "android-99" in miss_res.detail


def test_ensure_device_existing_avd_noop_and_runtime_conflict(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    avd_home = tmp_path / "avd-home"
    avd_home.mkdir()
    (avd_home / "pixel-35.ini").write_text("target=android-35\n", encoding="utf-8")
    avd_dir = avd_home / "pixel-35.avd"
    avd_dir.mkdir()
    (avd_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\nimage.sysdir.1=system-images/android-35/google_apis/x86_64/\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))

    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script="import sys; print('pixel-35'); sys.exit(0)\n",
        adb_script="import sys; print('List of devices attached'); sys.exit(0)\n",
        avdmanager_script="import sys; sys.exit(99)\n",  # Must not be called
        system_images=(("android-35", "google_apis", "x86_64"),),
    )
    driver = AndroidDriver(paths=paths, sdk_root=sdk)

    ok_res = driver.ensure_device(
        DeviceSpec(name="pixel-35", platform="android", preset="pixel_8", runtime="android-35")
    )
    assert ok_res.ok is True
    assert ok_res.data["created"] is False
    assert ok_res.data["device_id"] == "pixel-35"
    assert ok_res.data["prior_state"] == "stopped"

    conflict_res = driver.ensure_device(
        DeviceSpec(name="pixel-35", platform="android", preset="pixel_8", runtime="android-34")
    )
    assert conflict_res.ok is False
    assert conflict_res.data["conflict"] is True
    assert conflict_res.data["conflict_field"] == "runtime"


# ---------------------------------------------------------------------------
# boot_device & Single Per-Attempt Transition Ledger Tests
# ---------------------------------------------------------------------------


def test_boot_device_already_running_preserves_ownership(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    emulator_invoked = tmp_path / "emu_spawned"
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script=f"""
            import pathlib, sys
            pathlib.Path({str(emulator_invoked)!r}).write_text("spawned")
            sys.exit(1)
        """,
        adb_script="""
            import sys
            args = sys.argv[1:]
            if args == ["devices", "-l"]:
                print("List of devices attached")
                print("emulator-5554          device transport_id:1")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                print("pixel-live")
                print("OK")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "shell", "getprop", "sys.boot_completed"]:
                print("1")
                sys.exit(0)
            sys.exit(1)
        """,
    )

    driver = AndroidDriver(paths=paths, sdk_root=sdk)
    # Seed stale ledger state to confirm boot_device resets it at entry.
    driver.last_boot_transition = {"device": "stale", "did_transition": True, "partial_boot": True}

    res = driver.boot_device("pixel-live")
    assert res.ok is True
    assert res.data["device_id"] == "pixel-live"
    assert res.data["serial"] == "emulator-5554"
    assert res.data["prior_state"] == "running"
    assert res.data["lifecycle_transition"] == "already_running"
    assert res.data["partial_boot"] is False
    assert res.data["did_transition"] is False
    assert not emulator_invoked.exists()

    ledger = driver.last_boot_transition
    assert ledger is not None
    assert ledger["device"] == "pixel-live"
    assert ledger["did_transition"] is False
    assert ledger["prior_state"] == "running"
    assert ledger["partial_boot"] is False
    started_by_us, already_booted, uncertain, unknown = reconcile_boot_ownership(
        driver, boot_res=res, boot_exc=None, created_by_ensure=False
    )
    assert (started_by_us, already_booted, uncertain, unknown) == (False, True, False, False)


def test_boot_device_detached_launch_logs_quick_boot_and_poll(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    launch_meta = tmp_path / "launch_meta.json"
    poll_counter = tmp_path / "polls.txt"
    sdk = tmp_path / "sdk"

    _make_sdk_layout(
        sdk,
        emulator_script=f"""
            import json, os, pathlib, sys, time
            if "-list-avds" in sys.argv:
                print("pixel-boot")
                sys.exit(0)
            meta = {{
                "argv": sys.argv[1:],
                "pid": os.getpid(),
                "pgrp": os.getpgrp(),
            }}
            print("fake emulator started", flush=True)
            print("fake emulator stderr line", file=sys.stderr, flush=True)
            tmp_meta = pathlib.Path({str(launch_meta)!r} + f".{{os.getpid()}}.tmp")
            tmp_meta.write_text(json.dumps(meta), encoding="utf-8")
            os.replace(tmp_meta, {str(launch_meta)!r})
            time.sleep(30.0)
        """,
        adb_script=f"""
            import pathlib, sys
            args = sys.argv[1:]
            launched = pathlib.Path({str(launch_meta)!r}).exists()
            counter_path = pathlib.Path({str(poll_counter)!r})
            if args == ["devices", "-l"]:
                print("List of devices attached")
                if launched:
                    print("emulator-5554          device transport_id:1")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                print("pixel-boot")
                print("OK")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "shell", "getprop", "sys.boot_completed"]:
                n = int(counter_path.read_text()) if counter_path.exists() else 0
                n += 1
                counter_path.write_text(str(n))
                # Return empty on first poll, "1" on second poll
                print("1" if n >= 2 else "")
                sys.exit(0)
            sys.exit(1)
        """,
    )

    driver = AndroidDriver(paths=paths, sdk_root=sdk, boot_timeout=10.0, poll_interval=0.05)
    res = driver.boot_device("pixel-boot", quick_boot=False)
    pid: int | None = None
    try:
        assert res.ok is True, res.detail
        pid = res.data["pid"]
        assert isinstance(pid, int) and pid > 0
        assert res.data["device_id"] == "pixel-boot"
        assert res.data["serial"] == "emulator-5554"
        assert res.data["prior_state"] == "stopped"
        assert res.data["lifecycle_transition"] == "started"
        assert res.data["partial_boot"] is False
        assert res.data["did_transition"] is True
        assert res.data["gpu_mode"] == "swiftshader_indirect"
        assert res.data["quick_boot"] is False

        meta = json.loads(launch_meta.read_text(encoding="utf-8"))
        assert meta["argv"] == [
            "-avd",
            "pixel-boot",
            "-no-window",
            "-no-audio",
            "-no-boot-anim",
            "-gpu",
            "swiftshader_indirect",
            "-no-snapshot-load",
        ]
        # Detached in its own session / process group
        assert meta["pgrp"] == meta["pid"]
        assert meta["pgrp"] != os.getpgrp()

        # Private directory (0o700) and log file (0o600) permissions + redirected output
        android_dir = paths.home / "android"
        logs_dir = android_dir / "logs"
        log_file = logs_dir / "pixel-boot.log"
        assert stat.S_IMODE(os.stat(android_dir).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(logs_dir).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(log_file).st_mode) == 0o600
        log_text = log_file.read_text(encoding="utf-8")
        assert "fake emulator started" in log_text
        assert "fake emulator stderr line" in log_text

        ledger = driver.last_boot_transition
        assert ledger is not None
        assert ledger["did_transition"] is True
        assert ledger["partial_boot"] is False
        assert ledger["serial"] == "emulator-5554"
    finally:
        if pid is not None:
            with contextlib.suppress(OSError):
                os.killpg(pid, signal.SIGKILL)


def test_boot_device_quick_boot_default_omits_no_snapshot_load_and_uses_host_gpu(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        android_mod,
        "probe_host_vulkan_gpu",
        lambda *, timeout=5.0: HostVulkanGpuProbe(
            gpu_available=True,
            gpu_name="AMD Radeon RX 7900 XTX",
            state="hardware",
        ),
    )
    paths = SimboxPaths(home=tmp_path / "simbox")
    launch_meta = tmp_path / "launch_meta.json"
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script=f"""
            import json, os, pathlib, sys, time
            if "-list-avds" in sys.argv:
                print("pixel-fast")
                sys.exit(0)
            tmp_meta = pathlib.Path({str(launch_meta)!r} + f".{{os.getpid()}}.tmp")
            tmp_meta.write_text(
                json.dumps({{"argv": sys.argv[1:]}}), encoding="utf-8"
            )
            os.replace(tmp_meta, {str(launch_meta)!r})
            time.sleep(30.0)
        """,
        adb_script=f"""
            import pathlib, sys
            args = sys.argv[1:]
            launched = pathlib.Path({str(launch_meta)!r}).exists()
            if args == ["devices", "-l"]:
                print("List of devices attached")
                if launched:
                    print("emulator-5554 device")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                print("pixel-fast\\nOK")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "shell", "getprop", "sys.boot_completed"]:
                print("1")
                sys.exit(0)
            sys.exit(1)
        """,
    )
    driver = AndroidDriver(paths=paths, sdk_root=sdk, boot_timeout=10.0, poll_interval=0.05)
    res = driver.boot_device("pixel-fast")
    pid = res.data.get("pid")
    try:
        assert res.ok is True
        meta = json.loads(launch_meta.read_text(encoding="utf-8"))
        assert "-no-snapshot-load" not in meta["argv"]
        assert "-gpu" in meta["argv"]
        assert meta["argv"][meta["argv"].index("-gpu") + 1] == "host"
    finally:
        if isinstance(pid, int):
            with contextlib.suppress(OSError):
                os.killpg(pid, signal.SIGKILL)


def test_boot_device_partial_boot_rollback_on_timeout_kills_process_group(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    pid_file = tmp_path / "spawned_pids.json"
    child_lock = tmp_path / "grandchild_alive.lock"
    child_ready = tmp_path / "grandchild_ready.flag"
    child_lock.touch()
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script=f"""
            import json, os, pathlib, signal, subprocess, sys, time
            if "-list-avds" in sys.argv:
                print("pixel-hang")
                sys.exit(0)
            # Ignore SIGTERM to verify SIGKILL process-group escalation also kills children.
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            grandchild_code = (
                "import fcntl, os, pathlib, time\\n"
                "fd = os.open({str(child_lock)!r}, os.O_RDWR)\\n"
                "fcntl.flock(fd, fcntl.LOCK_EX)\\n"
                "pathlib.Path({str(child_ready)!r}).write_text('locked', encoding='utf-8')\\n"
                "time.sleep(60)\\n"
            )
            child = subprocess.Popen([sys.executable, "-c", grandchild_code])
            ready_flag = pathlib.Path({str(child_ready)!r})
            ready_deadline = time.monotonic() + 5.0
            while not ready_flag.exists() and time.monotonic() < ready_deadline:
                time.sleep(0.01)
            tmp_pid = pathlib.Path({str(pid_file) + ".tmp"!r})
            tmp_pid.write_text(
                json.dumps({{"parent": os.getpid(), "child": child.pid}}),
                encoding="utf-8",
            )
            os.replace(tmp_pid, {str(pid_file)!r})
            time.sleep(60.0)
        """,
        adb_script="""
            import sys
            args = sys.argv[1:]
            if args == ["devices", "-l"]:
                print("List of devices attached")
                sys.exit(0)
            sys.exit(1)
        """,
    )
    real_monotonic = time.monotonic
    real_sleep = time.sleep
    clock_offset = [0.0]
    monkeypatch.setattr(android_mod.time, "monotonic", lambda: real_monotonic() + clock_offset[0])

    driver = AndroidDriver(paths=paths, sdk_root=sdk, boot_timeout=10.0, poll_interval=0.02)
    real_resolve = driver._resolve_avd_serial_map

    def _sync_then_expire(*args: object, **kwargs: object) -> object:
        ledger_now = driver.last_boot_transition
        if ledger_now is not None and ledger_now.get("did_transition") is True:
            # Synchronize deterministically on grandchild lock + parent PID file BEFORE expiry.
            sync_deadline = real_monotonic() + 10.0
            while (not child_ready.exists() or not pid_file.exists()) and (
                real_monotonic() < sync_deadline
            ):
                real_sleep(0.01)
            assert child_ready.exists(), "grandchild did not acquire lock before sync deadline"
            assert pid_file.exists(), "fake emulator did not write readiness PID file"
            fd = os.open(child_lock, os.O_RDWR)
            try:
                with pytest.raises(BlockingIOError):
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd)
            clock_offset[0] += 15.0
            return {}, []
        return real_resolve(*args, **kwargs)

    monkeypatch.setattr(driver, "_resolve_avd_serial_map", _sync_then_expire)

    res = driver.boot_device("pixel-hang")

    assert res.ok is False
    assert res.data["partial_boot"] is True
    assert res.data["did_transition"] is True
    assert res.data["lifecycle_transition"] == "partial_boot"
    assert res.data["cleanup_attempted"] is True
    assert res.data["cleanup_succeeded"] is True
    assert res.data["timed_out"] is True

    ledger = driver.last_boot_transition
    assert ledger is not None
    assert ledger["partial_boot"] is True
    assert ledger["did_transition"] is True
    assert ledger["cleanup_attempted"] is True
    assert ledger["cleanup_succeeded"] is True

    pids = json.loads(pid_file.read_text(encoding="utf-8"))
    with pytest.raises(ProcessLookupError):
        os.kill(pids["parent"], 0)
    # Kernel releases grandchild's exclusive flock immediately when SIGKILL terminates it.
    assert child_ready.exists()
    _assert_flock_released(child_lock)


def test_boot_device_partial_boot_rollback_on_keyboard_interrupt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    pid_file = tmp_path / "emu_pid.txt"
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script=f"""
            import os, pathlib, sys, time
            if "-list-avds" in sys.argv:
                print("pixel-int")
                sys.exit(0)
            tmp_pid = pathlib.Path({str(pid_file) + ".tmp"!r})
            tmp_pid.write_text(str(os.getpid()), encoding="utf-8")
            os.replace(tmp_pid, {str(pid_file)!r})
            time.sleep(60.0)
        """,
        adb_script="""
            import sys
            if sys.argv[1:] == ["devices", "-l"]:
                print("List of devices attached")
                sys.exit(0)
            sys.exit(1)
        """,
    )
    driver = AndroidDriver(paths=paths, sdk_root=sdk, boot_timeout=10.0, poll_interval=0.05)

    real_resolve = driver._resolve_avd_serial_map

    def _interrupt_after_spawn(*args: object, **kwargs: object) -> object:
        ledger_now = driver.last_boot_transition
        if ledger_now is not None and ledger_now.get("did_transition") is True:
            # Synchronize on atomic readiness PID file before injecting KeyboardInterrupt.
            deadline = time.monotonic() + 5.0
            while not pid_file.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert pid_file.exists(), "fake emulator did not write readiness PID file"
            raise KeyboardInterrupt("user cancelled boot")
        return real_resolve(*args, **kwargs)

    monkeypatch.setattr(driver, "_resolve_avd_serial_map", _interrupt_after_spawn)

    with pytest.raises(KeyboardInterrupt) as exc_info:
        driver.boot_device("pixel-int")

    kb_exc = exc_info.value
    assert isinstance(getattr(kb_exc, "boot_op_id", None), str)
    kb_snap = getattr(kb_exc, "boot_transition", None)
    assert isinstance(kb_snap, dict)
    assert kb_snap["device"] == "pixel-int"
    assert kb_snap["partial_boot"] is True
    assert kb_snap["did_transition"] is True
    assert kb_snap["cleanup_attempted"] is True
    assert kb_snap["cleanup_succeeded"] is True

    ledger = driver.last_boot_transition
    assert ledger is not None
    assert ledger["partial_boot"] is True
    assert ledger["did_transition"] is True
    assert ledger["cleanup_attempted"] is True
    assert ledger["cleanup_succeeded"] is True

    spawned_pid = int(pid_file.read_text(encoding="utf-8"))
    with pytest.raises(ProcessLookupError):
        os.kill(spawned_pid, 0)


def test_boot_device_rejects_invalid_gpu_mode_and_non_bool_flags(tmp_path: Path) -> None:
    driver = AndroidDriver(paths=SimboxPaths(home=tmp_path / "simbox"))
    with pytest.raises(FabricError):
        driver.boot_device("pixel", gpu_mode="--inject")
    with pytest.raises(FabricError):
        driver.boot_device("pixel", quick_boot="yes")  # type: ignore[arg-type]
    with pytest.raises(FabricError):
        driver.boot_device("pixel", dry_run=1)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# stop_device Tests
# ---------------------------------------------------------------------------


def test_stop_device_kills_verified_serial_and_confirms_disappearance(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    console_tok = "test-console-tok"
    (fake_home / ".emulator_console_auth_token").write_text(f"{console_tok}\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(fake_home))

    killed_marker = tmp_path / "killed_polls.txt"
    with _FakeEmulatorConsole(
        avd_name="pixel-stop",
        auth_token=console_tok,
        on_kill=lambda: killed_marker.write_text("0", encoding="utf-8"),
    ) as console:
        sdk = tmp_path / "sdk"
        _make_sdk_layout(
            sdk,
            adb_script=f"""
                import pathlib, sys
                args = sys.argv[1:]
                marker = pathlib.Path({str(killed_marker)!r})
                serial = {console.serial!r}
                if args == ["devices", "-l"]:
                    print("List of devices attached")
                    if not marker.exists():
                        print(f"{{serial}}          device transport_id:1")
                    else:
                        n = int(marker.read_text())
                        marker.write_text(str(n + 1))
                        # Disappear on second post-kill poll
                        if n < 1:
                            print(f"{{serial}}          device transport_id:1")
                    sys.exit(0)
                if args == ["-s", serial, "emu", "avd", "name"]:
                    print("pixel-stop\\nOK")
                    sys.exit(0)
                sys.exit(1)
            """,
        )
        driver = AndroidDriver(paths=paths, sdk_root=sdk, stop_timeout=5.0, poll_interval=0.02)

        res = driver.stop_device("pixel-stop")
        assert res.ok is True, res.detail
        assert console.killed is True
        assert res.data["device_id"] == "pixel-stop"
        assert res.data["serial"] == console.serial
        assert res.data["lifecycle_transition"] == "stopped"
        assert res.data["already_stopped"] is False

        # Calling stop_device again is idempotent (already stopped -> ok=True)
        res2 = driver.stop_device("pixel-stop")
        assert res2.ok is True
        assert res2.data["already_stopped"] is True
        assert res2.data["lifecycle_transition"] == "already_stopped"


def test_stop_device_timeout_when_serial_remains_attached(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    with _FakeEmulatorConsole(avd_name="pixel-stuck") as console:
        sdk = tmp_path / "sdk"
        _make_sdk_layout(
            sdk,
            adb_script=f"""
                import sys
                args = sys.argv[1:]
                serial = {console.serial!r}
                if args == ["devices", "-l"]:
                    print("List of devices attached")
                    print(f"{{serial}} device")
                    sys.exit(0)
                if args == ["-s", serial, "emu", "avd", "name"]:
                    print("pixel-stuck\\nOK")
                    sys.exit(0)
                sys.exit(1)
            """,
        )
        driver = AndroidDriver(paths=paths, sdk_root=sdk, stop_timeout=0.8, poll_interval=0.03)
        res = driver.stop_device("pixel-stuck")
        assert console.killed is True
        assert res.ok is False
        assert res.data["timed_out"] is True


# ---------------------------------------------------------------------------
# install_app Tests
# ---------------------------------------------------------------------------


def test_install_app_validates_apk_and_checks_exit_and_output(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    apk = tmp_path / "-demo.apk"
    apk.write_bytes(b"PK\x03\x04apk-bytes")
    mode_file = tmp_path / "install_mode.txt"
    argv_file = tmp_path / "install_argv.json"
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        adb_script=f"""
            import json, pathlib, sys
            args = sys.argv[1:]
            if args == ["devices", "-l"]:
                print("List of devices attached")
                print("emulator-5554 device")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                print("pixel-app\\nOK")
                sys.exit(0)
            if args[:3] == ["-s", "emulator-5554", "install"]:
                pathlib.Path({str(argv_file)!r}).write_text(json.dumps(args), encoding="utf-8")
                mode = pathlib.Path({str(mode_file)!r}).read_text().strip()
                if mode == "ok":
                    print("Performing Streamed Install")
                    print("Success")
                    sys.exit(0)
                if mode == "rc0_failure":
                    print("Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE: signatures do not match]")
                    sys.exit(0)
                if mode == "rc0_no_success":
                    print("Performing Streamed Install")
                    sys.exit(0)
                if mode == "rc1_with_success":
                    print("Success")
                    sys.exit(1)
            sys.exit(1)
        """,
    )
    driver = AndroidDriver(paths=paths, sdk_root=sdk)

    # Reject non-.apk, NUL/control chars, missing file, directory named .apk
    bad_ext = tmp_path / "demo.ipa"
    bad_ext.write_bytes(b"x")
    with pytest.raises(FabricError):
        driver.install_app("pixel-app", bad_ext)
    with pytest.raises(FabricError):
        driver.install_app("pixel-app", Path("/tmp/bad\x00.apk"))
    with pytest.raises(FabricError):
        driver.install_app("pixel-app", tmp_path / "missing.apk")
    dir_apk = tmp_path / "dir.apk"
    dir_apk.mkdir()
    with pytest.raises(FabricError):
        driver.install_app("pixel-app", dir_apk)

    # Valid install checks returncode == 0 AND "Success" AND no "Failure ["
    mode_file.write_text("ok")
    ok_res = driver.install_app("pixel-app", apk)
    assert ok_res.ok is True
    assert ok_res.data["serial"] == "emulator-5554"
    assert json.loads(argv_file.read_text(encoding="utf-8")) == [
        "-s",
        "emulator-5554",
        "install",
        "-r",
        str(apk.resolve()),
    ]

    # Exit 0 with Failure [...] -> MUST FAIL
    mode_file.write_text("rc0_failure")
    assert driver.install_app("pixel-app", apk).ok is False

    # Exit 0 without "Success" -> MUST FAIL
    mode_file.write_text("rc0_no_success")
    assert driver.install_app("pixel-app", apk).ok is False

    # Non-zero exit even with "Success" -> MUST FAIL
    mode_file.write_text("rc1_with_success")
    assert driver.install_app("pixel-app", apk).ok is False


# ---------------------------------------------------------------------------
# launch_app Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_target",
    [
        "",
        "-n",
        "-p",
        "singleword",
        "com.example..app",
        "com.example.app;id",
        "com.example.app && id",
        "com.example.app | cat /etc/passwd",
        "com.example.app`id`",
        "com.example.app/.Main$(id)",
        "com.example.app/$PATH",
        "com.example.app/.Main;rm -rf /",
        "com.example.app\nid",
        "com.example.app with space",
        "com.example.app/.Main.",
        "com.example.app/..Main",
        "123.invalid.pkg",
    ],
)
def test_launch_app_rejects_shell_injection_and_malformed_targets(
    tmp_path: Path,
    bad_target: str,
) -> None:
    with pytest.raises(FabricError):
        validate_android_launch_target(bad_target)
    driver = AndroidDriver(paths=SimboxPaths(home=tmp_path / "simbox"))
    with pytest.raises(FabricError):
        driver.launch_app("pixel", bad_target)


def test_launch_app_package_component_inner_class_and_failure_text(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    argv_file = tmp_path / "launch_argv.json"
    mode_file = tmp_path / "launch_mode.txt"
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        adb_script=f"""
            import json, pathlib, sys
            args = sys.argv[1:]
            if args == ["devices", "-l"]:
                print("List of devices attached")
                print("emulator-5554 device")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                print("pixel-launch\\nOK")
                sys.exit(0)
            if args[:3] == ["-s", "emulator-5554", "shell"]:
                pathlib.Path({str(argv_file)!r}).write_text(json.dumps(args), encoding="utf-8")
                mode = pathlib.Path({str(mode_file)!r}).read_text().strip()
                if mode == "ok_monkey":
                    print("bash arg: -p")
                    print("bash arg: com.example.app")
                    print("Events injected: 1")
                    sys.exit(0)
                if mode == "ok_am":
                    print("Starting: Intent {{ cmp=com.example.app/.MainActivity }}")
                    print("Status: ok")
                    print("Complete")
                    sys.exit(0)
                if mode == "am_error":
                    print("Error: Activity class {{com.example.app/.Missing}} does not exist.")
                    sys.exit(0)
                if mode == "am_exception":
                    print("java.lang.SecurityException: Permission Denial")
                    sys.exit(0)
                if mode == "am_unresolved":
                    print("Warning: unable to resolve intent")
                    sys.exit(0)
                if mode == "monkey_no_act":
                    print("** No activities found to run, monkey aborted.")
                    sys.exit(0)
                if mode == "monkey_aborted":
                    print("monkey aborted")
                    sys.exit(0)
            sys.exit(1)
        """,
    )
    driver = AndroidDriver(paths=paths, sdk_root=sdk)

    # Plain package uses monkey
    mode_file.write_text("ok_monkey")
    res_pkg = driver.launch_app("pixel-launch", "com.example.app")
    assert res_pkg.ok is True
    assert json.loads(argv_file.read_text(encoding="utf-8")) == [
        "-s",
        "emulator-5554",
        "shell",
        "monkey",
        "-p",
        "com.example.app",
        "-c",
        "android.intent.category.LAUNCHER",
        "1",
    ]

    # Component with "/" uses am start -W -n
    mode_file.write_text("ok_am")
    res_cmp = driver.launch_app("pixel-launch", "com.example.app/.MainActivity")
    assert res_cmp.ok is True
    assert json.loads(argv_file.read_text(encoding="utf-8")) == [
        "-s",
        "emulator-5554",
        "shell",
        "am",
        "start",
        "-W",
        "-n",
        "com.example.app/.MainActivity",
    ]

    # Inner-class activity with "$" is shell-quoted to prevent remote $ expansion
    res_inner = driver.launch_app("pixel-launch", "com.example.app/.MainActivity$Inner")
    assert res_inner.ok is True
    assert json.loads(argv_file.read_text(encoding="utf-8"))[-1] == (
        "'com.example.app/.MainActivity$Inner'"
    )

    # All command-specific failure markers fail even when exit code is 0
    for fail_mode in (
        "am_error",
        "am_exception",
        "am_unresolved",
        "monkey_no_act",
        "monkey_aborted",
    ):
        mode_file.write_text(fail_mode)
        target = (
            "com.example.app/.MainActivity" if fail_mode.startswith("am_") else "com.example.app"
        )
        fail_res = driver.launch_app("pixel-launch", target)
        assert fail_res.ok is False, f"{fail_mode} should have failed"

    # Non-empty args rejected cleanly
    with pytest.raises(FabricError):
        driver.launch_app("pixel-launch", "com.example.app", args=("--debug",))


# ---------------------------------------------------------------------------
# Binary Screenshot Tests
# ---------------------------------------------------------------------------


def test_screenshot_preserves_embedded_crlf_binary_png_and_validates(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    expected_png = _make_valid_png_with_crlf_in_idat(width=4, height=4)
    source_png = tmp_path / "source.png"
    source_png.write_bytes(expected_png)
    mode_file = tmp_path / "shot_mode.txt"

    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        adb_script=f"""
            import pathlib, sys
            args = sys.argv[1:]
            if args == ["devices", "-l"]:
                print("List of devices attached")
                print("emulator-5554 device")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                print("pixel-shot\\nOK")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "exec-out", "screencap", "-p"]:
                mode = pathlib.Path({str(mode_file)!r}).read_text().strip()
                raw = pathlib.Path({str(source_png)!r}).read_bytes()
                if mode == "valid":
                    sys.stdout.buffer.write(raw)
                    sys.stdout.buffer.flush()
                    sys.exit(0)
                if mode == "mangled_crlf":
                    # Simulate broken text-mode CRLF replacement -> MUST be rejected!
                    sys.stdout.buffer.write(raw.replace(b"\\r\\n", b"\\n"))
                    sys.stdout.buffer.flush()
                    sys.exit(0)
                if mode == "oversized":
                    sys.stdout.buffer.write(b"\\x89PNG\\r\\n\\x1a\\n" + b"A" * 4096)
                    sys.stdout.buffer.flush()
                    sys.exit(0)
                sys.stderr.write("screencap failed\\n")
                sys.exit(1)
            sys.exit(1)
        """,
    )
    driver = AndroidDriver(paths=paths, sdk_root=sdk)

    # 1. Valid binary PNG with embedded 0x0d 0x0a preserved byte-for-byte
    mode_file.write_text("valid")
    out_file = tmp_path / "shots" / "screen.png"
    res = driver.screenshot("pixel-shot", out_file)
    assert res.ok is True, res.detail
    assert res.data["width"] == 4
    assert res.data["height"] == 4
    assert res.data["device_id"] == "pixel-shot"
    assert res.data["serial"] == "emulator-5554"
    written = out_file.read_bytes()
    assert written == expected_png
    assert b"\r\n" in written[8:]  # Embedded 0x0d 0x0a inside IDAT survived untouched!

    # 2. Corrupted / CRLF-mangled PNG is rejected and never written
    mode_file.write_text("mangled_crlf")
    bad_out = tmp_path / "shots" / "bad.png"
    bad_res = driver.screenshot("pixel-shot", bad_out)
    assert bad_res.ok is False
    assert not bad_out.exists()

    # 3. Symlink or directory output_path rejected upfront
    sym_out = tmp_path / "shots" / "link.png"
    sym_out.symlink_to(out_file)
    with pytest.raises(FabricError):
        driver.screenshot("pixel-shot", sym_out)
    with pytest.raises(FabricError):
        driver.screenshot("pixel-shot", tmp_path / "shots")


def test_screenshot_enforces_max_png_file_bytes_cap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        adb_script="""
            import sys
            args = sys.argv[1:]
            if args == ["devices", "-l"]:
                print("List of devices attached")
                print("emulator-5554 device")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                print("pixel-cap\\nOK")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "exec-out", "screencap", "-p"]:
                sys.stdout.buffer.write(b"\\x89PNG\\r\\n\\x1a\\n" + b"X" * 2048)
                sys.stdout.buffer.flush()
                sys.exit(0)
            sys.exit(1)
        """,
    )
    monkeypatch.setattr(android_mod, "MAX_PNG_FILE_BYTES", 256)
    driver = AndroidDriver(paths=paths, sdk_root=sdk)
    out_file = tmp_path / "capped.png"
    res = driver.screenshot("pixel-cap", out_file)
    assert res.ok is False
    assert res.data.get("size_exceeded") is True
    assert not out_file.exists()


def test_last_boot_transition_lock_and_copy_isolation(tmp_path: Path) -> None:
    driver = AndroidDriver(paths=SimboxPaths(home=tmp_path / "simbox"))
    assert driver.last_boot_transition is None
    driver.last_boot_transition = {"device": "avd1", "did_transition": False}
    snap = driver.last_boot_transition
    assert snap is not None
    snap["did_transition"] = True
    # Mutating returned snapshot must not corrupt internal lock-guarded ledger
    assert driver.last_boot_transition == {"device": "avd1", "did_transition": False}
    with pytest.raises(FabricError):
        driver.last_boot_transition = "invalid"  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# PR #66 Round 1 Review Regression Tests
# ---------------------------------------------------------------------------


def test_os_default_sdk_root_fallback_linux_and_darwin_host_isolated(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()

    # 1. Isolated fake HOME without Android/Sdk still reports UNSUPPORTED (never leaks host HOME)
    empty_home = tmp_path / "empty-home"
    empty_home.mkdir()
    monkeypatch.setenv("HOME", str(empty_home))
    manifest_missing = AndroidDriver(paths=paths, kvm_device=kvm_dev).probe_capabilities()
    assert manifest_missing.status is NodeStatus.UNSUPPORTED

    # 2. Linux fallback discovers <HOME>/Android/Sdk when ANDROID_HOME/ANDROID_SDK_ROOT unset
    linux_home = tmp_path / "linux-home"
    linux_sdk = linux_home / "Android" / "Sdk"
    _make_sdk_layout(
        linux_sdk,
        emulator_script="""
            import sys
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                sys.exit(0)
            sys.exit(1)
        """,
        system_images=(("android-35", "google_apis", "x86_64"),),
    )
    monkeypatch.setenv("HOME", str(linux_home))
    driver_linux = AndroidDriver(paths=paths, kvm_device=kvm_dev)
    tools_linux = driver_linux._discover_tools()
    assert tools_linux.adb == linux_sdk / "platform-tools" / "adb"
    assert tools_linux.emulator == linux_sdk / "emulator" / "emulator"
    assert tools_linux.avdmanager == linux_sdk / "cmdline-tools" / "latest" / "bin" / "avdmanager"
    manifest_linux = driver_linux.probe_capabilities()
    assert manifest_linux.status is NodeStatus.READY
    assert manifest_linux.supported_runtimes == (
        "android-35",
        "system-images;android-35;google_apis;x86_64",
    )

    # 3. macOS fallback discovers <HOME>/Library/Android/sdk when env vars unset
    monkeypatch.setattr("sys.platform", "darwin")
    darwin_home = tmp_path / "darwin-home"
    darwin_sdk = darwin_home / "Library" / "Android" / "sdk"
    _make_sdk_layout(darwin_sdk, system_images=(("android-35", "google_apis", "arm64-v8a"),))
    monkeypatch.setenv("HOME", str(darwin_home))
    tools_darwin = AndroidDriver(paths=paths)._discover_tools()
    assert tools_darwin.adb == darwin_sdk / "platform-tools" / "adb"
    assert tools_darwin.emulator == darwin_sdk / "emulator" / "emulator"


@pytest.mark.parametrize(
    "selector",
    ["Android API 35", "API 35", "android-api-35", "android-35", "35"],
)
def test_runtime_selector_normalization_uses_shared_router_helper(
    tmp_path: Path,
    selector: str,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    record_file = tmp_path / "avd_call.json"
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script="import sys; sys.exit(0)\n",
        avdmanager_script=f"""
            import json, pathlib, sys
            pathlib.Path({str(record_file)!r}).write_text(
                json.dumps(sys.argv[1:]), encoding="utf-8"
            )
            sys.exit(0)
        """,
        system_images=(
            ("android-35", "google_apis", "x86_64"),
            ("android-34", "google_apis", "x86_64"),
        ),
    )
    driver = AndroidDriver(paths=paths, sdk_root=sdk)
    spec = DeviceSpec(name="pixel-api35", platform="android", preset="pixel_8", runtime=selector)
    res = driver.ensure_device(spec)
    assert res.ok is True, res.detail
    assert res.data["package"] == "system-images;android-35;google_apis;x86_64"
    assert res.data["runtime"] == "android-35"


def test_split_sdk_roots_align_avdmanager_and_advertised_runtimes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()

    sdk_a = tmp_path / "sdk-a"
    sdk_b = tmp_path / "sdk-b"
    call_a = tmp_path / "call_a.json"
    call_b = tmp_path / "call_b.json"

    _make_sdk_layout(
        sdk_a,
        with_adb=True,
        with_emulator=True,
        with_avdmanager=True,
        emulator_script="""
            import sys
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                sys.exit(0)
            sys.exit(1)
        """,
        avdmanager_script=f"""
            import json, os, pathlib, sys
            pathlib.Path({str(call_a)!r}).write_text(
                json.dumps(
                    {{
                        "root": "A",
                        "argv": sys.argv[1:],
                        "env_home": os.environ.get("ANDROID_HOME"),
                    }}
                ),
                encoding="utf-8",
            )
            sys.exit(0)
        """,
        system_images=(("android-34", "google_apis", "x86_64"),),
    )
    # SDK B has android-35 WITHOUT avdmanager first: android-35 MUST NOT be advertised
    _make_sdk_layout(
        sdk_b,
        with_adb=False,
        with_emulator=False,
        with_avdmanager=False,
        system_images=(("android-35", "google_apis", "x86_64"),),
    )
    monkeypatch.setenv("ANDROID_HOME", str(sdk_a))
    monkeypatch.setenv("ANDROID_SDK_ROOT", str(sdk_b))

    driver = AndroidDriver(paths=paths, kvm_device=kvm_dev)
    manifest_split_uncreatable = driver.probe_capabilities()
    assert manifest_split_uncreatable.status is NodeStatus.READY
    assert manifest_split_uncreatable.supported_runtimes == (
        "android-34",
        "system-images;android-34;google_apis;x86_64",
    )

    # Add avdmanager in SDK B: android-35 becomes advertised and uses SDK B's avdmanager + env.
    _write_exec_script(
        sdk_b / "cmdline-tools" / "latest" / "bin" / "avdmanager",
        f"""
            import json, os, pathlib, sys
            pathlib.Path({str(call_b)!r}).write_text(
                json.dumps({{
                    "root": "B",
                    "argv": sys.argv[1:],
                    "android_home": os.environ.get("ANDROID_HOME"),
                    "android_sdk_root": os.environ.get("ANDROID_SDK_ROOT"),
                }}),
                encoding="utf-8",
            )
            sys.exit(0)
        """,
    )
    manifest_both = driver.probe_capabilities()
    assert manifest_both.supported_runtimes == (
        "android-35",
        "android-34",
        "system-images;android-35;google_apis;x86_64",
        "system-images;android-34;google_apis;x86_64",
    )

    spec_35 = DeviceSpec(
        name="pixel-b35", platform="android", preset="pixel_8", runtime="Android API 35"
    )
    res = driver.ensure_device(spec_35)
    assert res.ok is True, res.detail
    assert not call_a.exists()
    recorded_b = json.loads(call_b.read_text(encoding="utf-8"))
    assert recorded_b["root"] == "B"
    assert recorded_b["android_home"] == str(sdk_b)
    assert recorded_b["android_sdk_root"] == str(sdk_b)
    assert recorded_b["argv"] == [
        "create",
        "avd",
        "-n",
        "pixel-b35",
        "-k",
        "system-images;android-35;google_apis;x86_64",
        "--device",
        "pixel_8",
    ]


def test_ensure_device_preset_conflict_and_concurrent_duplicate_race_without_force(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    avd_home = tmp_path / "avd-home"
    avd_home.mkdir()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))

    # 1. Existing AVD with config.ini hw.device.name=pixel_6 conflicts with requested pixel_8
    (avd_home / "pixel-existing.ini").write_text("target=android-35\n", encoding="utf-8")
    existing_dir = avd_home / "pixel-existing.avd"
    existing_dir.mkdir()
    (existing_dir / "config.ini").write_text(
        "hw.device.name=pixel_6\nimage.sysdir.1=system-images/android-35/google_apis/x86_64/\n",
        encoding="utf-8",
    )

    race_created_flag = tmp_path / "race_created.txt"
    race_preset_file = tmp_path / "race_preset.txt"
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script=f"""
            import pathlib, sys
            if "-list-avds" in sys.argv:
                print("pixel-existing")
                if pathlib.Path({str(race_created_flag)!r}).exists():
                    print("pixel-race")
                sys.exit(0)
            sys.exit(1)
        """,
        adb_script="import sys; print('List of devices attached'); sys.exit(0)\n",
        avdmanager_script=f"""
            import pathlib, sys
            # Ensure --force is NEVER passed
            assert "--force" not in sys.argv, f"unexpected --force in {{sys.argv}}"
            # Simulate an external creator racing and creating pixel-race right before us
            avd_dir = pathlib.Path({str(avd_home)!r})
            (avd_dir / "pixel-race.ini").write_text("target=android-35\\n", encoding="utf-8")
            cfg_dir = avd_dir / "pixel-race.avd"
            cfg_dir.mkdir(exist_ok=True)
            preset = pathlib.Path({str(race_preset_file)!r}).read_text().strip()
            (cfg_dir / "config.ini").write_text(
                f"hw.device.name={{preset}}\\n"
                "image.sysdir.1=system-images/android-35/google_apis/x86_64/\\n",
                encoding="utf-8",
            )
            pathlib.Path({str(race_created_flag)!r}).write_text("1")
            sys.stderr.write(
                "Error: Android Virtual Device 'pixel-race' already exists. "
                "Use --force if you want to replace it.\\n"
            )
            sys.exit(1)
        """,
        system_images=(("android-35", "google_apis", "x86_64"),),
    )

    driver = AndroidDriver(paths=paths, sdk_root=sdk)

    # Existing AVD preset mismatch -> conflict (no overwrite)
    preset_conflict = driver.ensure_device(
        DeviceSpec(
            name="pixel-existing", platform="android", preset="pixel_8", runtime="android-35"
        )
    )
    assert preset_conflict.ok is False
    assert preset_conflict.data["conflict"] is True
    assert preset_conflict.data["conflict_field"] == "preset"
    assert preset_conflict.data["actual_preset"] == "pixel_6"

    # Existing AVD matching normalized preset ("Pixel 6" == "pixel_6") -> succeeds
    preset_ok = driver.ensure_device(
        DeviceSpec(name="pixel-existing", platform="android", preset="Pixel 6", runtime="API 35")
    )
    assert preset_ok.ok is True
    assert preset_ok.data["created"] is False

    # Concurrent duplicate race with MATCHING config -> succeeds with created=False
    race_preset_file.write_text("pixel_8")
    race_ok = driver.ensure_device(
        DeviceSpec(name="pixel-race", platform="android", preset="pixel_8", runtime="android-35")
    )
    assert race_ok.ok is True, race_ok.detail
    assert race_ok.data["created"] is False

    # Reset flag and simulate concurrent duplicate race with CONFLICTING preset -> fails closed!
    race_created_flag.unlink()
    race_preset_file.write_text("pixel_6")
    race_conflict = driver.ensure_device(
        DeviceSpec(name="pixel-race", platform="android", preset="pixel_8", runtime="android-35")
    )
    assert race_conflict.ok is False
    assert race_conflict.data["conflict"] is True
    assert race_conflict.data["conflict_field"] == "preset"


def test_boot_device_preexisting_unresolved_serial_preserves_ownership_and_kills_redundant_spawn(
    tmp_path: Path,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    spawned_pid_file = tmp_path / "redundant_pid.txt"
    avd_query_counter = tmp_path / "avd_queries.txt"
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script=f"""
            import os, pathlib, sys, time
            if "-list-avds" in sys.argv:
                print("pixel-pre")
                sys.exit(0)
            tmp_pid = pathlib.Path({str(spawned_pid_file) + ".tmp"!r})
            tmp_pid.write_text(str(os.getpid()), encoding="utf-8")
            os.replace(tmp_pid, {str(spawned_pid_file)!r})
            time.sleep(60.0)
        """,
        adb_script=f"""
            import pathlib, sys
            args = sys.argv[1:]
            if args == ["devices", "-l"]:
                # emulator-5554 is ALREADY attached before boot_device spawns anything
                print("List of devices attached")
                print("emulator-5554          device transport_id:1")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                cnt_path = pathlib.Path({str(avd_query_counter)!r})
                n = int(cnt_path.read_text()) if cnt_path.exists() else 0
                n += 1
                cnt_path.write_text(str(n))
                # First query (pre-spawn Step 1) fails -> emulator-5554 is unresolved.
                # Subsequent query (post-spawn poll) resolves to pixel-pre!
                if n == 1:
                    sys.stderr.write("error: timeout\\n")
                    sys.exit(1)
                print("pixel-pre")
                print("OK")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "shell", "getprop", "sys.boot_completed"]:
                print("1")
                sys.exit(0)
            sys.exit(1)
        """,
    )

    driver = AndroidDriver(paths=paths, sdk_root=sdk, boot_timeout=10.0, poll_interval=0.05)
    res = driver.boot_device("pixel-pre")
    try:
        assert res.ok is True, res.detail
        assert res.data["serial"] == "emulator-5554"
        assert res.data["prior_state"] == "running"
        assert res.data["lifecycle_transition"] == "already_running"
        assert res.data["already_booted"] is True
        assert res.data["partial_boot"] is False
        assert res.data["did_transition"] is False
        assert res.data["redundant_spawn_cleaned"] is True

        # Redundant duplicate spawned emulator process was cleanly terminated
        if spawned_pid_file.exists():
            redundant_pid = int(spawned_pid_file.read_text(encoding="utf-8"))
            with pytest.raises(ProcessLookupError):
                os.kill(redundant_pid, 0)

        # Ownership reconciliation must NOT treat pre-existing emulator-5554 as started_by_us
        started_by_us, already_booted, uncertain, unknown = reconcile_boot_ownership(
            driver, boot_res=res, boot_exc=None, created_by_ensure=False
        )
        assert (started_by_us, already_booted, uncertain, unknown) == (False, True, False, False)
    finally:
        _cleanup_fake_emulator_pid_file(spawned_pid_file)


def test_boot_device_shared_deadline_bounds_adb_inventory_round(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script="import sys; print('pixel-budget'); sys.exit(0)\n",
        adb_script="import sys; sys.exit(0)\n",
    )

    now = [100.0]

    def _fake_monotonic() -> float:
        return now[0]

    def _fake_sleep(secs: float) -> None:
        now[0] += max(0.0, secs)

    monkeypatch.setattr(android_mod.time, "monotonic", _fake_monotonic)
    monkeypatch.setattr(android_mod.time, "sleep", _fake_sleep)

    class _FakePopen:
        pid = 424242

        def __init__(self, *_args: object, **_kwargs: object) -> None:
            self._rc: int | None = None

        def poll(self) -> int | None:
            return self._rc

        def terminate(self) -> None:
            self._rc = -signal.SIGTERM

        def kill(self) -> None:
            self._rc = -signal.SIGKILL

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            if self._rc is None:
                self._rc = 0
            return self._rc

    spawned_instances: list[_FakePopen] = []

    def _fake_popen(*args: object, **kwargs: object) -> _FakePopen:
        inst = _FakePopen(*args, **kwargs)
        spawned_instances.append(inst)
        return inst

    monkeypatch.setattr(android_mod.subprocess, "Popen", _fake_popen)
    monkeypatch.setattr(android_mod.os, "killpg", lambda _pid, _sig: None)

    driver = AndroidDriver(
        paths=paths,
        sdk_root=sdk,
        boot_timeout=5.0,
        poll_interval=0.1,
        command_timeout=30.0,
    )
    monkeypatch.setattr(driver, "_list_avds", lambda *_args, **_kwargs: ["pixel-budget"])

    list_calls = 0
    list_deadlines: list[float | None] = []
    queried_calls: list[tuple[str, float | None]] = []

    def _controlled_list_adb_devices(
        _adb_bin: Path,
        *,
        timeout: float | None = None,
        deadline: float | None = None,
        sdk_root: Path | None = None,
    ) -> list[android_mod._AdbDevice]:
        nonlocal list_calls
        del timeout, sdk_root
        list_calls += 1
        list_deadlines.append(deadline)
        if list_calls == 1:
            return []
        # Post-spawn poll: consume 4s of the 5s boot budget and return 3 emulator serials.
        now[0] = 104.0
        return [
            android_mod._AdbDevice("emulator-5554", "device", {"transport_id": "1"}),
            android_mod._AdbDevice("emulator-5556", "device", {"transport_id": "2"}),
            android_mod._AdbDevice("emulator-5558", "device", {"transport_id": "3"}),
        ]

    def _controlled_query_name(
        _adb_bin: Path,
        serial: str,
        *,
        timeout: float | None = None,
        deadline: float | None = None,
        sdk_root: Path | None = None,
    ) -> str | None:
        del timeout, sdk_root
        queried_calls.append((serial, deadline))
        # First query runs until past boot_deadline (105.0); loop must abort before serial #2.
        now[0] = 105.5
        return "other_avd"

    monkeypatch.setattr(driver, "_list_adb_devices", _controlled_list_adb_devices)
    monkeypatch.setattr(driver, "_query_emulator_avd_name", _controlled_query_name)

    res = driver.boot_device("pixel-budget")

    assert res.ok is False
    assert res.data["timed_out"] is True
    assert res.data["partial_boot"] is True
    assert res.data["did_transition"] is True
    assert res.data["cleanup_succeeded"] is True
    assert len(spawned_instances) == 1
    assert list_deadlines == [None, 105.0]
    # Deterministically proves the first name query executed with the exact boot_deadline
    # and zero subsequent name queries started after expiry.
    assert queried_calls == [("emulator-5554", 105.0)]


def test_stop_device_and_list_devices_fail_closed_on_unresolved_adb_emulators(
    tmp_path: Path,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script="import sys; print('pixel-target'); sys.exit(0)\n",
        adb_script="""
            import sys
            args = sys.argv[1:]
            if args == ["devices", "-l"]:
                print("List of devices attached")
                print("emulator-5554          device transport_id:1")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                sys.stderr.write("KO: emulator console unreachable\\n")
                sys.exit(1)
            sys.exit(1)
        """,
    )
    driver = AndroidDriver(paths=paths, sdk_root=sdk)

    # stop_device MUST NOT falsely report ok=True / already_stopped=True when serials are unresolved
    stop_res = driver.stop_device("pixel-target")
    assert stop_res.ok is False
    assert stop_res.data["unverified"] is True
    assert stop_res.data["already_stopped"] is False
    assert stop_res.data["unresolved_serials"] == ["emulator-5554"]

    # list_devices MUST report state="unknown" instead of "stopped" when serials are unresolved
    devices = driver.list_devices()
    assert len(devices) == 1
    assert devices[0]["name"] == "pixel-target"
    assert devices[0]["state"] == "unknown"
    assert devices[0]["unresolved_serials"] == ["emulator-5554"]


# ---------------------------------------------------------------------------
# PR #66 Round 2 Review Regression Tests
# ---------------------------------------------------------------------------


def test_terminate_process_group_controlled_signal_and_reap_sequence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify SIGTERM -> wait -> SIGKILL -> reap with controlled process state (no /proc)."""
    events: list[tuple[str, Any]] = []

    def _fake_killpg(pid: int, sig: int) -> None:
        events.append(("killpg", (pid, sig)))

    monkeypatch.setattr(android_mod.os, "killpg", _fake_killpg)

    class _ControlledPopen:
        def __init__(
            self, pid: int, *, ignore_sigterm: bool, interrupt_grace: bool = False
        ) -> None:
            self.pid = pid
            self._ignore_sigterm = ignore_sigterm
            self._interrupt_grace = interrupt_grace
            self._rc: int | None = None
            self._wait_calls = 0

        def poll(self) -> int | None:
            return self._rc

        def terminate(self) -> None:
            events.append(("terminate", self.pid))
            if not self._ignore_sigterm:
                self._rc = -signal.SIGTERM

        def kill(self) -> None:
            events.append(("kill", self.pid))
            self._rc = -signal.SIGKILL

        def wait(self, timeout: float | None = None) -> int:
            self._wait_calls += 1
            events.append(("wait", (self.pid, self._wait_calls, timeout)))
            if self._wait_calls == 1 and self._interrupt_grace:
                raise KeyboardInterrupt("interrupted during grace wait")
            if self._wait_calls == 1 and self._ignore_sigterm:
                raise subprocess.TimeoutExpired(["emulator"], timeout or 1.5)
            if self._rc is None:
                self._rc = -signal.SIGKILL
            return self._rc

    # 1. Process ignores SIGTERM -> escalates to SIGKILL and reaps cleanly
    proc_stubborn = _ControlledPopen(515151, ignore_sigterm=True)
    ok = android_mod._terminate_process_group(proc_stubborn, grace_seconds=0.25)  # type: ignore[arg-type]
    assert ok is True
    assert events == [
        ("killpg", (515151, signal.SIGTERM)),
        ("terminate", 515151),
        ("wait", (515151, 1, 0.25)),
        ("killpg", (515151, signal.SIGKILL)),
        ("kill", 515151),
        ("wait", (515151, 2, 0.25)),
    ]

    # 2. KeyboardInterrupt during grace wait STILL sends SIGKILL and reaps in finally
    events.clear()
    proc_interrupted = _ControlledPopen(616161, ignore_sigterm=True, interrupt_grace=True)
    with pytest.raises(KeyboardInterrupt):
        android_mod._terminate_process_group(proc_interrupted, grace_seconds=0.25)  # type: ignore[arg-type]
    assert ("killpg", (616161, signal.SIGKILL)) in events
    assert ("kill", 616161) in events
    assert ("wait", (616161, 2, 0.25)) in events


def test_duplicate_package_across_sdk_roots_retains_usable_avdmanager_and_skips_invalid_override(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()

    # 1. Invalid ANDROID_HOME override (nonexistent path / file) MUST NOT mask valid HOME SDK
    fake_home = tmp_path / "home"
    fallback_sdk = fake_home / "Android" / "Sdk"
    _make_sdk_layout(
        fallback_sdk,
        emulator_script="""
            import sys
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                sys.exit(0)
            sys.exit(1)
        """,
        system_images=(("android-35", "google_apis", "x86_64"),),
    )
    bad_file = tmp_path / "not-a-dir"
    bad_file.write_text("file", encoding="utf-8")
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("ANDROID_HOME", str(tmp_path / "does-not-exist"))
    monkeypatch.setenv("ANDROID_SDK_ROOT", str(bad_file))

    driver_fallback = AndroidDriver(paths=paths, kvm_device=kvm_dev)
    tools_fb = driver_fallback._discover_tools()
    assert tools_fb.sdk_roots == (fallback_sdk,)
    manifest_fb = driver_fallback.probe_capabilities()
    assert manifest_fb.status is NodeStatus.READY
    assert manifest_fb.supported_runtimes == (
        "android-35",
        "system-images;android-35;google_apis;x86_64",
    )

    # 2. Both SDK A (no avdmanager) and SDK B (has avdmanager) contain the SAME android-35 package.
    # Filtering SDK roots BEFORE deduplicating packages MUST retain SDK B's copy and resolve
    # avdmanager once per unique SDK root (not once per image).
    sdk_a = tmp_path / "sdk-a"
    sdk_b = tmp_path / "sdk-b"
    call_b = tmp_path / "call_b.json"

    _make_sdk_layout(
        sdk_a,
        with_adb=True,
        with_emulator=True,
        with_avdmanager=False,
        emulator_script="""
            import sys
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                sys.exit(0)
            sys.exit(1)
        """,
        system_images=(
            ("android-35", "google_apis", "x86_64"),
            ("android-34", "google_apis", "x86_64"),
        ),
    )
    _make_sdk_layout(
        sdk_b,
        with_adb=False,
        with_emulator=False,
        with_avdmanager=True,
        avdmanager_script=f"""
            import json, os, pathlib, sys
            pathlib.Path({str(call_b)!r}).write_text(
                json.dumps({{
                    "argv": sys.argv[1:],
                    "android_home": os.environ.get("ANDROID_HOME"),
                    "android_sdk_root": os.environ.get("ANDROID_SDK_ROOT"),
                }}),
                encoding="utf-8",
            )
            sys.exit(0)
        """,
        system_images=(
            ("android-35", "google_apis", "x86_64"),
            ("android-35", "default", "x86_64"),
            ("android-34", "google_apis", "x86_64"),
        ),
    )
    monkeypatch.setenv("ANDROID_HOME", str(sdk_a))
    monkeypatch.setenv("ANDROID_SDK_ROOT", str(sdk_b))

    driver_dup = AndroidDriver(paths=paths, kvm_device=kvm_dev)
    resolve_calls: list[Path] = []
    real_resolve_mgr = driver_dup._resolve_avdmanager_for_sdk_root

    def _counting_resolve_mgr(tools: android_mod._AndroidTools, root: Path) -> Path | None:
        resolve_calls.append(root)
        return real_resolve_mgr(tools, root)

    monkeypatch.setattr(driver_dup, "_resolve_avdmanager_for_sdk_root", _counting_resolve_mgr)

    manifest_dup = driver_dup.probe_capabilities()
    assert manifest_dup.status is NodeStatus.READY
    assert manifest_dup.supported_runtimes == (
        "android-35",
        "android-34",
        "system-images;android-35;google_apis;x86_64",
        "system-images;android-35;default;x86_64",
        "system-images;android-34;google_apis;x86_64",
    )
    # 5 total images across 2 roots (plus fallback HOME root) -> resolved once per unique root
    assert len(resolve_calls) == len(driver_dup._discover_tools().sdk_roots)

    res = driver_dup.ensure_device(
        DeviceSpec(name="pixel-dup35", platform="android", preset="pixel_8", runtime="android-35")
    )
    assert res.ok is True, res.detail
    assert res.data["created"] is True
    assert res.data["sdk_root"] == str(sdk_b)
    recorded = json.loads(call_b.read_text(encoding="utf-8"))
    assert recorded["android_home"] == str(sdk_b)
    assert recorded["android_sdk_root"] == str(sdk_b)
    assert "system-images;android-35;google_apis;x86_64" in recorded["argv"]


def test_ensure_then_boot_across_new_driver_instance_uses_selected_image_sdk_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AVD created from SDK B while ANDROID_HOME=SDK A boots with SDK B across driver instances."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    fake_home = tmp_path / "user-home"
    avd_home = fake_home / ".android" / "avd"
    avd_home.mkdir(parents=True)
    sdk_a = tmp_path / "sdk-a"
    sdk_b = fake_home / "Android" / "Sdk"
    launch_env_file = tmp_path / "emulator_boot_env.json"

    _make_sdk_layout(
        sdk_a,
        with_adb=True,
        with_emulator=True,
        with_avdmanager=False,
        emulator_script=f"""
            import json, os, pathlib, sys, time
            avd_dir = pathlib.Path({str(avd_home)!r})
            if "-list-avds" in sys.argv:
                for ini in sorted(avd_dir.glob("*.ini")):
                    print(ini.stem)
                sys.exit(0)
            tmp_env = pathlib.Path({str(launch_env_file)!r} + f".{{os.getpid()}}.tmp")
            tmp_env.write_text(
                json.dumps({{
                    "argv": sys.argv[1:],
                    "android_home": os.environ.get("ANDROID_HOME"),
                    "android_sdk_root": os.environ.get("ANDROID_SDK_ROOT"),
                }}),
                encoding="utf-8",
            )
            os.replace(tmp_env, {str(launch_env_file)!r})
            time.sleep(30.0)
        """,
        adb_script=f"""
            import json, pathlib, sys
            args = sys.argv[1:]
            booted = pathlib.Path({str(launch_env_file)!r}).exists()
            if args == ["devices", "-l"]:
                print("List of devices attached")
                if booted:
                    print("emulator-5554          device transport_id:1")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                meta = json.loads(pathlib.Path({str(launch_env_file)!r}).read_text())
                avd_name = meta["argv"][meta["argv"].index("-avd") + 1]
                print(avd_name)
                print("OK")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "shell", "getprop", "sys.boot_completed"]:
                print("1")
                sys.exit(0)
            sys.exit(1)
        """,
        system_images=(),
    )
    _make_sdk_layout(
        sdk_b,
        with_adb=False,
        with_emulator=False,
        with_avdmanager=True,
        avdmanager_script=f"""
            import pathlib, sys
            args = sys.argv[1:]
            name = args[args.index("-n") + 1]
            pkg = args[args.index("-k") + 1]
            parts = pkg.split(";")
            sysdir = f"system-images/{{parts[1]}}/{{parts[2]}}/{{parts[3]}}/"
            avd_home = pathlib.Path({str(avd_home)!r})
            avd_dir = avd_home / f"{{name}}.avd"
            avd_dir.mkdir(parents=True, exist_ok=True)
            (avd_home / f"{{name}}.ini").write_text(
                f"path={{avd_dir}}\\ntarget={{parts[1]}}\\n", encoding="utf-8"
            )
            (avd_dir / "config.ini").write_text(
                f"hw.device.name=pixel_8\\nimage.sysdir.1={{sysdir}}\\n", encoding="utf-8"
            )
            sys.exit(0)
        """,
        system_images=(("android-35", "google_apis", "x86_64"),),
    )

    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("ANDROID_HOME", str(sdk_a))
    monkeypatch.setenv("ANDROID_SDK_ROOT", str(sdk_a))

    # Driver instance 1 creates the AVD from SDK B
    driver_1 = AndroidDriver(paths=paths)
    ensure_res = driver_1.ensure_device(
        DeviceSpec(name="pixel-split", platform="android", preset="pixel_8", runtime="android-35")
    )
    assert ensure_res.ok is True, ensure_res.detail
    assert ensure_res.data["created"] is True
    assert ensure_res.data["sdk_root"] == str(sdk_b)
    sidecars = list((paths.home / "android" / "avd-meta").glob("pixel-split-*.json"))
    assert len(sidecars) == 1
    meta_sidecar = sidecars[0]
    assert stat.S_IMODE(os.stat(meta_sidecar).st_mode) == 0o600

    # Boot 1: remove SDK B from root discovery (switch HOME to an empty dir) while keeping
    # ANDROID_AVD_HOME pointing to the same AVD -> MUST rely on the persisted sidecar!
    other_home = tmp_path / "other-home-no-sdk"
    other_home.mkdir()
    monkeypatch.setenv("HOME", str(other_home))
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))
    driver_2 = AndroidDriver(paths=paths, boot_timeout=10.0, poll_interval=0.05)
    assert sdk_b not in driver_2._discover_tools().sdk_roots
    boot_res = driver_2.boot_device("pixel-split")
    pid = boot_res.data.get("pid")
    try:
        assert boot_res.ok is True, boot_res.detail
        assert boot_res.data["sdk_root"] == str(sdk_b)
        boot_env = json.loads(launch_env_file.read_text(encoding="utf-8"))
        assert boot_env["android_home"] == str(sdk_b)
        assert boot_env["android_sdk_root"] == str(sdk_b)
    finally:
        if isinstance(pid, int):
            with contextlib.suppress(OSError):
                os.killpg(pid, signal.SIGKILL)

    # Boot 2: delete the sidecar AND restore SDK B to HOME root discovery -> verifies config.ini
    # fallback independently from sidecar loading.
    launch_env_file.unlink()
    meta_sidecar.unlink()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.delenv("ANDROID_AVD_HOME", raising=False)
    driver_3 = AndroidDriver(paths=paths, boot_timeout=10.0, poll_interval=0.05)
    assert sdk_b in driver_3._discover_tools().sdk_roots
    boot_res_no_sidecar = driver_3.boot_device("pixel-split")
    pid_3 = boot_res_no_sidecar.data.get("pid")
    try:
        assert boot_res_no_sidecar.ok is True, boot_res_no_sidecar.detail
        assert boot_res_no_sidecar.data["sdk_root"] == str(sdk_b)
        boot_env_3 = json.loads(launch_env_file.read_text(encoding="utf-8"))
        assert boot_env_3["android_home"] == str(sdk_b)
        assert boot_env_3["android_sdk_root"] == str(sdk_b)
    finally:
        if isinstance(pid_3, int):
            with contextlib.suppress(OSError):
                os.killpg(pid_3, signal.SIGKILL)


def test_existing_avd_custom_pointer_path_and_contradictory_package_runtime_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Follow pointer .ini path/path.rel safely and reject contradictory package selectors."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    android_user_home = tmp_path / "android-user"
    avd_home = android_user_home / "avd"
    avd_home.mkdir(parents=True)
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))

    # 1. Astra P2 New #4: existing AVD at custom path= with target=android-34 and NO image.sysdir.1
    custom_34_dir = tmp_path / "moved-storage" / "pixel-custom-34.avd"
    custom_34_dir.mkdir(parents=True)
    (avd_home / "pixel-custom-34.ini").write_text(
        f"path={custom_34_dir}\ntarget=android-34\n",
        encoding="utf-8",
    )
    (custom_34_dir / "config.ini").write_text("hw.device.name=pixel_8\n", encoding="utf-8")

    # 2. CodeRabbit 987-988: custom path= with pixel_6 profile (no sibling <name>.avd!)
    custom_moved_dir = tmp_path / "moved-storage" / "pixel-moved.avd"
    custom_moved_dir.mkdir(parents=True)
    (avd_home / "pixel-moved.ini").write_text(
        f"path={custom_moved_dir}\ntarget=android-35\n",
        encoding="utf-8",
    )
    (custom_moved_dir / "config.ini").write_text(
        "hw.device.name=pixel_6\nimage.sysdir.1=system-images/android-35/google_apis/x86_64/\n",
        encoding="utf-8",
    )

    # 3. Relative path.rel= under ANDROID_USER_HOME (avd_home.parent)
    rel_dir = android_user_home / "custom-rel" / "pixel-rel.avd"
    rel_dir.mkdir(parents=True)
    (avd_home / "pixel-rel.ini").write_text(
        "path.rel=custom-rel/pixel-rel.avd\ntarget=android-35\n",
        encoding="utf-8",
    )
    (rel_dir / "config.ini").write_text(
        "hw.device.name=pixel_6\nimage.sysdir.1=system-images/android-35/google_apis/x86_64/\n",
        encoding="utf-8",
    )

    # 4. Unsafe path.rel traversal MUST NOT resolve and MUST NOT pass explicit preset
    (avd_home / "pixel-traversal.ini").write_text(
        "path.rel=../../outside\ntarget=android-35\n",
        encoding="utf-8",
    )

    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script=(
            "import sys\n"
            "for n in ('pixel-custom-34', 'pixel-moved', 'pixel-rel', 'pixel-traversal'):\n"
            "    print(n)\n"
            "sys.exit(0)\n"
        ),
        adb_script="import sys; print('List of devices attached'); sys.exit(0)\n",
        avdmanager_script="import sys; sys.exit(99)\n",
        system_images=(
            ("android-34", "google_apis", "x86_64"),
            ("android-35", "google_apis", "x86_64"),
        ),
    )
    driver = AndroidDriver(paths=paths, sdk_root=sdk)

    # Contradictory package selector against target=android-34 MUST fail closed!
    bad_pkg = driver.ensure_device(
        DeviceSpec(
            name="pixel-custom-34",
            platform="android",
            preset="pixel_8",
            runtime="system-images;android-35;google_apis;x86_64",
        )
    )
    assert bad_pkg.ok is False
    assert bad_pkg.data["conflict"] is True
    assert bad_pkg.data["conflict_field"] == "runtime"
    assert bad_pkg.data["actual_runtime"] == "android-34"

    # Matching API runtime selector without config.ini image.sysdir fails bootability check
    # consistently with boot_device() until config.ini declares image.sysdir.1!
    missing_sysdir_34 = driver.ensure_device(
        DeviceSpec(
            name="pixel-custom-34",
            platform="android",
            preset="pixel_8",
            runtime="android-34",
        )
    )
    assert missing_sysdir_34.ok is False
    assert missing_sysdir_34.data["conflict"] is True
    assert missing_sysdir_34.data["conflict_field"] == "image.sysdir"
    assert missing_sysdir_34.data["missing_config_sysdir"] is True
    assert "image.sysdir" in missing_sysdir_34.detail

    # Once config.ini records matching image.sysdir.1, matching API and package both succeed
    (custom_34_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\nimage.sysdir.1=system-images/android-34/google_apis/x86_64/\n",
        encoding="utf-8",
    )
    ok_api34 = driver.ensure_device(
        DeviceSpec(
            name="pixel-custom-34",
            platform="android",
            preset="pixel_8",
            runtime="android-34",
        )
    )
    assert ok_api34.ok is True, ok_api34.detail
    ok_pkg34 = driver.ensure_device(
        DeviceSpec(
            name="pixel-custom-34",
            platform="android",
            preset="pixel_8",
            runtime="system-images;android-34;google_apis;x86_64",
        )
    )
    assert ok_pkg34.ok is True, ok_pkg34.detail
    still_bad_pkg35 = driver.ensure_device(
        DeviceSpec(
            name="pixel-custom-34",
            platform="android",
            preset="pixel_8",
            runtime="system-images;android-35;google_apis;x86_64",
        )
    )
    assert still_bad_pkg35.ok is False
    assert still_bad_pkg35.data["conflict"] is True

    # Custom path= profile pixel_6 rejects pixel_8 and accepts pixel_6
    moved_conflict = driver.ensure_device(
        DeviceSpec(name="pixel-moved", platform="android", preset="pixel_8", runtime="android-35")
    )
    assert moved_conflict.ok is False
    assert moved_conflict.data["conflict"] is True
    assert moved_conflict.data["conflict_field"] == "preset"
    assert moved_conflict.data["actual_preset"] == "pixel_6"
    assert (
        driver.ensure_device(
            DeviceSpec(
                name="pixel-moved", platform="android", preset="pixel_6", runtime="android-35"
            )
        ).ok
        is True
    )

    # Custom path.rel= profile pixel_6 rejects pixel_8 and accepts pixel_6
    rel_conflict = driver.ensure_device(
        DeviceSpec(name="pixel-rel", platform="android", preset="pixel_8", runtime="android-35")
    )
    assert rel_conflict.ok is False
    assert rel_conflict.data["conflict_field"] == "preset"
    assert rel_conflict.data["actual_preset"] == "pixel_6"
    assert (
        driver.ensure_device(
            DeviceSpec(name="pixel-rel", platform="android", preset="pixel_6", runtime="android-35")
        ).ok
        is True
    )

    # Traversal path.rel fails closed on non-default preset (unverifiable profile)
    trav_res = driver.ensure_device(
        DeviceSpec(
            name="pixel-traversal", platform="android", preset="pixel_8", runtime="android-35"
        )
    )
    assert trav_res.ok is False
    assert trav_res.data["conflict"] is True
    assert trav_res.data["conflict_field"] == "preset"


def test_minor_api_level_36_1_aligned_with_router_and_distinct_from_36(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify minor API selectors (36.1 / android-36.1 / Android API 36.1) stay distinct from 36."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()
    avd_home = tmp_path / "avd-home"
    avd_home.mkdir()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))

    # Existing AVD targeting android-36.1
    (avd_home / "pixel-36-1.ini").write_text("target=android-36.1\n", encoding="utf-8")
    existing_dir = avd_home / "pixel-36-1.avd"
    existing_dir.mkdir()
    (existing_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\nimage.sysdir.1=system-images/android-36.1/google_apis/x86_64/\n",
        encoding="utf-8",
    )

    sdk_both = tmp_path / "sdk-both"
    _make_sdk_layout(
        sdk_both,
        emulator_script="""
            import sys
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                print("pixel-36-1")
                sys.exit(0)
            sys.exit(1)
        """,
        adb_script="import sys; print('List of devices attached'); sys.exit(0)\n",
        avdmanager_script="import sys; sys.exit(0)\n",
        system_images=(
            ("android-36", "google_apis", "x86_64"),
            ("android-36.1", "google_apis", "x86_64"),
            ("android-35", "google_apis", "x86_64"),
        ),
    )

    driver = AndroidDriver(paths=paths, sdk_root=sdk_both, kvm_device=kvm_dev)
    manifest = driver.probe_capabilities()
    assert manifest.status is NodeStatus.READY
    # Newest minor sorts strictly ahead of major-only 36 and 35
    assert manifest.supported_runtimes == (
        "android-36.1",
        "android-36",
        "android-35",
        "system-images;android-36.1;google_apis;x86_64",
        "system-images;android-36;google_apis;x86_64",
        "system-images;android-35;google_apis;x86_64",
    )

    # Ensure creation selects android-36.1 for all 36.1 variants, and android-36 for 36 variants
    for sel_36_1 in ("36.1", "android-36.1", "Android API 36.1", "api-36.1"):
        res_36_1 = driver.ensure_device(
            DeviceSpec(name="new-36-1", platform="android", preset="pixel_8", runtime=sel_36_1)
        )
        assert res_36_1.ok is True, res_36_1.detail
        assert res_36_1.data["package"] == "system-images;android-36.1;google_apis;x86_64"
        assert res_36_1.data["runtime"] == "android-36.1"

    for sel_36 in ("36", "android-36", "Android API 36"):
        res_36 = driver.ensure_device(
            DeviceSpec(name="new-36", platform="android", preset="pixel_8", runtime=sel_36)
        )
        assert res_36.ok is True, res_36.detail
        assert res_36.data["package"] == "system-images;android-36;google_apis;x86_64"
        assert res_36.data["runtime"] == "android-36"

    # Existing android-36.1 AVD accepts 36.1 selectors and REJECTS 36 selectors
    assert (
        driver.ensure_device(
            DeviceSpec(
                name="pixel-36-1", platform="android", preset="pixel_8", runtime="Android API 36.1"
            )
        ).ok
        is True
    )
    conflict_36 = driver.ensure_device(
        DeviceSpec(name="pixel-36-1", platform="android", preset="pixel_8", runtime="36")
    )
    assert conflict_36.ok is False
    assert conflict_36.data["conflict"] is True
    assert conflict_36.data["conflict_field"] == "runtime"

    # Router keeps 36.1 strictly distinct from 36 on single-runtime node manifests
    sdk_only_36_1 = tmp_path / "sdk-only-36-1"
    _make_sdk_layout(
        sdk_only_36_1,
        emulator_script="""
            import sys
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                sys.exit(0)
            sys.exit(1)
        """,
        system_images=(("android-36.1", "google_apis", "x86_64"),),
    )
    manifest_36_1 = AndroidDriver(
        paths=paths, sdk_root=sdk_only_36_1, kvm_device=kvm_dev
    ).probe_capabilities()
    assert manifest_36_1.supported_runtimes == (
        "android-36.1",
        "system-images;android-36.1;google_apis;x86_64",
    )

    router = PolicyRouter(PolicyConfig())
    decision = router.select_node(
        [manifest_36_1],
        RouteRequirements(step=StepKind.BOOT, platform="android", runtime="Android API 36.1"),
    )
    assert decision.selected_node.node_id == "local-android"
    with pytest.raises(FabricError):
        router.select_node(
            [manifest_36_1],
            RouteRequirements(step=StepKind.BOOT, platform="android", runtime="Android API 36"),
        )


@pytest.mark.parametrize("preexisting_was_unresolved", [False, True])
def test_boot_device_port_reuse_by_new_emulator_does_not_kill_spawned_process(
    tmp_path: Path,
    preexisting_was_unresolved: bool,
) -> None:
    """Reusing emulator-5554 after another emulator exits must NOT misclassify/kill our spawn."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    spawned_flag = tmp_path / "spawned.flag"
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script=f"""
            import os, pathlib, sys, time
            if "-list-avds" in sys.argv:
                print("pixel-reused")
                sys.exit(0)
            pathlib.Path({str(spawned_flag)!r}).write_text(str(os.getpid()), encoding="utf-8")
            time.sleep(30.0)
        """,
        adb_script=f"""
            import pathlib, sys
            args = sys.argv[1:]
            spawned = pathlib.Path({str(spawned_flag)!r}).exists()
            unresolved_pre = {preexisting_was_unresolved!r}
            if args == ["devices", "-l"]:
                print("List of devices attached")
                if not spawned:
                    # Earlier unrelated emulator held port 5554 under transport_id:1
                    print("emulator-5554          device transport_id:1")
                else:
                    # Earlier emulator exited; our newly spawned emulator took 5554 (transport_id:2)
                    print("emulator-5554          device transport_id:2")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                if not spawned:
                    if unresolved_pre:
                        sys.stderr.write("error: timeout\\n")
                        sys.exit(1)
                    print("other_avd")
                    print("OK")
                    sys.exit(0)
                print("pixel-reused")
                print("OK")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "shell", "getprop", "sys.boot_completed"]:
                print("1")
                sys.exit(0)
            sys.exit(1)
        """,
    )

    driver = AndroidDriver(paths=paths, sdk_root=sdk, boot_timeout=10.0, poll_interval=0.05)
    res = driver.boot_device("pixel-reused")
    pid = res.data.get("pid")
    try:
        assert res.ok is True, res.detail
        assert res.data["serial"] == "emulator-5554"
        assert res.data["prior_state"] == "stopped"
        assert res.data["lifecycle_transition"] == "started"
        assert res.data["already_booted"] is False
        assert res.data["did_transition"] is True
        assert res.data["partial_boot"] is False
        assert isinstance(pid, int)
        # Our newly spawned emulator MUST still be alive (not falsely killed as redundant!)
        os.kill(pid, 0)
    finally:
        if isinstance(pid, int):
            with contextlib.suppress(OSError):
                os.killpg(pid, signal.SIGKILL)


def test_boot_device_preexisting_serial_rebound_to_other_avd_does_not_report_running(
    tmp_path: Path,
) -> None:
    """If a pre-existing booting emulator exits and another AVD takes its port, boot fails."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    boot_poll_count = tmp_path / "boot_polls.txt"
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script="import sys; sys.exit(99)\n",
        adb_script=f"""
            import pathlib, sys
            args = sys.argv[1:]
            cnt_file = pathlib.Path({str(boot_poll_count)!r})
            polls = int(cnt_file.read_text()) if cnt_file.exists() else 0
            if args == ["devices", "-l"]:
                print("List of devices attached")
                print("emulator-5554          device transport_id:1")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                # Initially pixel-orig owns emulator-5554; after first boot check, pixel-orig
                # exited and other_avd bound emulator-5554.
                if polls == 0:
                    print("pixel-orig")
                else:
                    print("other_avd")
                print("OK")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "shell", "getprop", "sys.boot_completed"]:
                cnt_file.write_text(str(polls + 1))
                # First poll: pixel-orig still booting; subsequent polls: replacement is booted
                print("1" if polls >= 1 else "")
                sys.exit(0)
            sys.exit(1)
        """,
    )

    driver = AndroidDriver(paths=paths, sdk_root=sdk, boot_timeout=5.0, poll_interval=0.02)
    res = driver.boot_device("pixel-orig")

    assert res.ok is False
    assert res.data["serial"] == "emulator-5554"
    assert res.data["serial_rebound"] is True
    assert res.data["actual_avd"] == "other_avd"
    assert res.data["did_transition"] is False
    assert res.data["partial_boot"] is False
    assert "other_avd" in res.detail


# ---------------------------------------------------------------------------
# PR #66 Round 3 Review Regression Tests
# ---------------------------------------------------------------------------


def test_host_abi_filtering_rejects_arm64_api28_plus_on_x86_64_and_x86_on_arm64(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Filter out system images and AVDs whose ABI cannot execute on the host architecture."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()
    avd_home = tmp_path / "avd-home"
    avd_home.mkdir()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))

    # 1. x86_64 host with KVM and ONLY android-35 arm64-v8a image MUST NOT advertise android-35/BOOT
    sdk_arm_only = tmp_path / "sdk-arm-only"
    _make_sdk_layout(
        sdk_arm_only,
        emulator_script="""
            import sys
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                sys.exit(0)
            sys.exit(1)
        """,
        avdmanager_script="import sys; sys.exit(0)\n",
        system_images=(("android-35", "google_apis", "arm64-v8a"),),
    )
    driver_x86 = AndroidDriver(paths=paths, sdk_root=sdk_arm_only, kvm_device=kvm_dev)
    manifest_arm_only = driver_x86.probe_capabilities()
    assert manifest_arm_only.status is NodeStatus.DEGRADED
    assert manifest_arm_only.supported_runtimes == ()
    assert manifest_arm_only.supported_steps == ()
    assert any("incompatible" in w.lower() and "x86_64" in w for w in manifest_arm_only.warnings)

    # _select_system_image and ensure_device also reject arm64-v8a at API >= 28 on x86_64
    scanned = android_mod._scan_system_images_with_status([sdk_arm_only]).images
    assert (
        android_mod._select_system_image(scanned, requested_runtime=None, host_arch="x86_64")
        is None
    )
    ensure_fail = driver_x86.ensure_device(
        DeviceSpec(name="pixel-arm", platform="android", preset="pixel_8", runtime="android-35")
    )
    assert ensure_fail.ok is False
    assert "arm64-v8a" in ensure_fail.detail

    # 2. Adding compatible x86_64 image alongside arm64-v8a makes x86_64 eligible ONLY
    _make_complete_system_image(sdk_arm_only, "android-35", "google_apis", "x86_64")
    manifest_mixed = driver_x86.probe_capabilities()
    assert manifest_mixed.status is NodeStatus.READY
    assert manifest_mixed.supported_steps == ANDROID_SUPPORTED_STEPS
    assert manifest_mixed.supported_runtimes == (
        "android-35",
        "system-images;android-35;google_apis;x86_64",
    )
    assert "system-images;android-35;google_apis;arm64-v8a" not in manifest_mixed.supported_runtimes

    # Explicit incompatible arm64-v8a package selector is rejected on x86_64
    arm_pkg_fail = driver_x86.ensure_device(
        DeviceSpec(
            name="pixel-arm-pkg",
            platform="android",
            preset="pixel_8",
            runtime="system-images;android-35;google_apis;arm64-v8a",
        )
    )
    assert arm_pkg_fail.ok is False

    # 3. Existing arm64-v8a API 35 AVD on x86_64 is ignored in probe and rejected in ensure_device
    (avd_home / "legacy-arm.ini").write_text("target=android-35\n", encoding="utf-8")
    arm_avd_dir = avd_home / "legacy-arm.avd"
    arm_avd_dir.mkdir()
    (arm_avd_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\nimage.sysdir.1=system-images/android-35/google_apis/arm64-v8a/\n",
        encoding="utf-8",
    )
    sdk_avd_only = tmp_path / "sdk-avd-only"
    _make_sdk_layout(
        sdk_avd_only,
        emulator_script="""
            import sys
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                print("legacy-arm")
                sys.exit(0)
            sys.exit(1)
        """,
        adb_script="import sys; print('List of devices attached'); sys.exit(0)\n",
        system_images=(),
    )
    driver_avd_incompat = AndroidDriver(paths=paths, sdk_root=sdk_avd_only, kvm_device=kvm_dev)
    manifest_incompat_avd = driver_avd_incompat.probe_capabilities()
    assert manifest_incompat_avd.status is NodeStatus.DEGRADED
    assert manifest_incompat_avd.supported_runtimes == ()
    assert manifest_incompat_avd.supported_steps == ()
    assert any("legacy-arm" in w for w in manifest_incompat_avd.warnings)

    existing_abi_err = driver_avd_incompat.ensure_device(
        DeviceSpec(name="legacy-arm", platform="android", preset="pixel_8", runtime="android-35")
    )
    assert existing_abi_err.ok is False
    assert existing_abi_err.data["conflict"] is True
    assert existing_abi_err.data["conflict_field"] == "abi"

    # 4. On arm64 host, x86_64 is rejected while arm64-v8a IS eligible and advertised
    monkeypatch.setattr("platform.machine", lambda: "arm64")
    manifest_arm_host = driver_x86.probe_capabilities()
    assert manifest_arm_host.status is NodeStatus.READY
    assert manifest_arm_host.supported_runtimes == (
        "android-35",
        "system-images;android-35;google_apis;arm64-v8a",
    )
    assert "system-images;android-35;google_apis;x86_64" not in manifest_arm_host.supported_runtimes


def test_exact_android_package_selector_routes_strictly_through_router(tmp_path: Path) -> None:
    """Exact system-images package selectors route strictly to matching runnable nodes."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script="""
            import sys
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                sys.exit(0)
            sys.exit(1)
        """,
        system_images=(
            ("android-35", "google_apis", "x86_64"),
            ("android-35", "google_apis", "arm64-v8a"),  # filtered out on x86_64
        ),
    )
    manifest = AndroidDriver(paths=paths, sdk_root=sdk, kvm_device=kvm_dev).probe_capabilities()
    assert manifest.status is NodeStatus.READY

    exact_pkg = "system-images;android-35;google_apis;x86_64"
    wrong_tag = "system-images;android-35;default;x86_64"
    wrong_abi = "system-images;android-35;google_apis;arm64-v8a"

    assert runtime_matches(exact_pkg, manifest.supported_runtimes, platform="android") is True
    assert runtime_matches(wrong_tag, manifest.supported_runtimes, platform="android") is False
    assert runtime_matches(wrong_abi, manifest.supported_runtimes, platform="android") is False
    assert (
        runtime_matches("Android API 35", manifest.supported_runtimes, platform="android") is True
    )

    router = PolicyRouter(PolicyConfig())
    decision = router.select_node(
        [manifest],
        RouteRequirements(step=StepKind.BOOT, platform="android", runtime=exact_pkg),
    )
    assert decision.selected_node.node_id == "local-android"

    for bad_pkg in (wrong_tag, wrong_abi):
        with pytest.raises(FabricError):
            router.select_node(
                [manifest],
                RouteRequirements(step=StepKind.BOOT, platform="android", runtime=bad_pkg),
            )


def test_boot_device_preserves_preexisting_attachment_across_transient_adb_inventory_error(
    tmp_path: Path,
) -> None:
    """Transient adb devices -l error must NOT prune pre-spawn unresolved attachment records."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    devices_call_count = tmp_path / "devices_calls.txt"
    spawned_pid_file = tmp_path / "spawned_pid.txt"
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script=f"""
            import os, pathlib, sys, time
            if "-list-avds" in sys.argv:
                print("pixel-transient")
                sys.exit(0)
            tmp_pid = pathlib.Path({str(spawned_pid_file) + ".tmp"!r})
            tmp_pid.write_text(str(os.getpid()), encoding="utf-8")
            os.replace(tmp_pid, {str(spawned_pid_file)!r})
            time.sleep(60.0)
        """,
        adb_script=f"""
            import pathlib, sys
            args = sys.argv[1:]
            cnt_path = pathlib.Path({str(devices_call_count)!r})
            if args == ["devices", "-l"]:
                n = int(cnt_path.read_text()) if cnt_path.exists() else 0
                n += 1
                cnt_path.write_text(str(n))
                if n == 1:
                    # Pre-spawn Step 1: unresolved transport_id:1
                    print("List of devices attached")
                    print("emulator-5554          device transport_id:1")
                    sys.exit(0)
                if n == 2:
                    # First post-spawn inventory poll fails transiently!
                    sys.stderr.write("error: adb daemon restarting\\n")
                    sys.exit(1)
                # Subsequent polls succeed with the SAME transport_id:1
                print("List of devices attached")
                print("emulator-5554          device transport_id:1")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                n = int(cnt_path.read_text()) if cnt_path.exists() else 0
                if n <= 1:
                    sys.stderr.write("error: timeout\\n")
                    sys.exit(1)
                print("pixel-transient")
                print("OK")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "shell", "getprop", "sys.boot_completed"]:
                print("1")
                sys.exit(0)
            sys.exit(1)
        """,
    )

    driver = AndroidDriver(paths=paths, sdk_root=sdk, boot_timeout=10.0, poll_interval=0.02)
    res = driver.boot_device("pixel-transient")
    try:
        assert res.ok is True, res.detail
        assert res.data["serial"] == "emulator-5554"
        assert res.data["prior_state"] == "running"
        assert res.data["lifecycle_transition"] == "already_running"
        assert res.data["already_booted"] is True
        assert res.data["did_transition"] is False
        assert res.data["partial_boot"] is False
        assert res.data["redundant_spawn_cleaned"] is True
        if spawned_pid_file.exists():
            with pytest.raises(ProcessLookupError):
                os.kill(int(spawned_pid_file.read_text(encoding="utf-8")), 0)
    finally:
        _cleanup_fake_emulator_pid_file(spawned_pid_file)


def test_stop_device_bound_console_leaves_replacement_avd_running_and_fails_when_unbound(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Bound console shutdown never stops a replacement AVD and fails closed when unbound."""
    paths = SimboxPaths(home=tmp_path / "simbox")

    # 1. Replacement AVD B took over the port after initial ADB lookup reported AVD A
    with _FakeEmulatorConsole(avd_name="avd_b") as console_b:
        sdk = tmp_path / "sdk-rebound"
        _make_sdk_layout(
            sdk,
            adb_script=f"""
                import sys
                args = sys.argv[1:]
                serial = {console_b.serial!r}
                if args == ["devices", "-l"]:
                    print("List of devices attached")
                    print(f"{{serial}}          device transport_id:1")
                    sys.exit(0)
                if args == ["-s", serial, "emu", "avd", "name"]:
                    # Stale pre-reassignment resolution reported avd_a
                    print("avd_a\\nOK")
                    sys.exit(0)
                if args == ["-s", serial, "emu", "kill"]:
                    # Unbound adb emu kill MUST NEVER be called
                    sys.exit(99)
                sys.exit(1)
            """,
        )
        driver = AndroidDriver(paths=paths, sdk_root=sdk, stop_timeout=3.0, poll_interval=0.02)
        res = driver.stop_device("avd_a")
        assert res.ok is False
        assert res.data["serial_rebound"] is True
        assert res.data["actual_avd"] == "avd_b"
        assert res.data["lifecycle_transition"] == "noop"
        assert console_b.killed is False
        assert "kill" not in console_b.commands

    # 2. Unreachable console port (injected deterministically) fails closed without unbound adb kill
    unbound_kill_flag = tmp_path / "unbound_adb_kill_called"
    closed_serial = "emulator-5554"
    connect_attempts: list[tuple[tuple[str, int], float | None]] = []

    def _refuse_connection(
        address: tuple[str, int],
        timeout: float | None = None,
    ) -> socket.socket:
        connect_attempts.append((address, timeout))
        raise ConnectionRefusedError("simulated refused emulator console port")

    monkeypatch.setattr(android_mod.socket, "create_connection", _refuse_connection)

    sdk_closed = tmp_path / "sdk-closed"
    _make_sdk_layout(
        sdk_closed,
        adb_script=f"""
            import pathlib, sys
            args = sys.argv[1:]
            serial = {closed_serial!r}
            if args == ["devices", "-l"]:
                print("List of devices attached")
                print(f"{{serial}}          device transport_id:1")
                sys.exit(0)
            if args == ["-s", serial, "emu", "avd", "name"]:
                print("avd_a\\nOK")
                sys.exit(0)
            if args == ["-s", serial, "emu", "kill"]:
                pathlib.Path({str(unbound_kill_flag)!r}).write_text("called")
                print("OK")
                sys.exit(0)
            sys.exit(1)
        """,
    )
    driver_closed = AndroidDriver(paths=paths, sdk_root=sdk_closed, stop_timeout=3.0)
    res_closed = driver_closed.stop_device("avd_a")
    assert res_closed.ok is False
    assert res_closed.data["binding_failed"] is True
    assert len(connect_attempts) == 1
    assert connect_attempts[0][0] == ("127.0.0.1", 5554)
    assert not unbound_kill_flag.exists()


def test_ensure_device_metadata_write_failure_reports_created_and_repairs_on_retry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Report created=True/stopped if sidecar save fails after AVD creation and repair on retry."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    avd_home = tmp_path / "avd-home"
    avd_home.mkdir()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))
    avdmanager_calls = tmp_path / "avdmanager_calls.txt"

    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script=f"""
            import pathlib, sys
            avd_dir = pathlib.Path({str(avd_home)!r})
            if "-list-avds" in sys.argv:
                for ini in sorted(avd_dir.glob("*.ini")):
                    print(ini.stem)
                sys.exit(0)
            sys.exit(1)
        """,
        adb_script="import sys; print('List of devices attached'); sys.exit(0)\n",
        avdmanager_script=f"""
            import pathlib, sys
            calls_path = pathlib.Path({str(avdmanager_calls)!r})
            n = int(calls_path.read_text()) if calls_path.exists() else 0
            calls_path.write_text(str(n + 1))
            avd_dir = pathlib.Path({str(avd_home)!r})
            data_dir = avd_dir / "pixel-enospc.avd"
            data_dir.mkdir(parents=True, exist_ok=True)
            (avd_dir / "pixel-enospc.ini").write_text(
                f"path={{data_dir}}\\ntarget=android-35\\n", encoding="utf-8"
            )
            (data_dir / "config.ini").write_text(
                "hw.device.name=pixel_8\\n"
                "image.sysdir.1=system-images/android-35/google_apis/x86_64/\\n",
                encoding="utf-8",
            )
            sys.exit(0)
        """,
        system_images=(("android-35", "google_apis", "x86_64"),),
    )

    driver = AndroidDriver(paths=paths, sdk_root=sdk)
    real_save = driver._save_avd_sdk_root
    fail_once = [True]

    def _enospc_once(*args: Any, **kwargs: Any) -> None:
        if fail_once[0]:
            fail_once[0] = False
            raise OSError(errno.ENOSPC, "No space left on device")
        real_save(*args, **kwargs)

    monkeypatch.setattr(driver, "_save_avd_sdk_root", _enospc_once)
    spec = DeviceSpec(
        name="pixel-enospc", platform="android", preset="pixel_8", runtime="android-35"
    )

    # First attempt: avdmanager creates AVD on disk, sidecar write fails with ENOSPC
    first = driver.ensure_device(spec)
    assert first.ok is False
    assert first.data["created"] is True
    assert first.data["metadata_persisted"] is False
    assert first.data["state"] == "stopped"
    assert first.data["prior_state"] == "absent"
    assert avdmanager_calls.read_text() == "1"

    # Retry: takes existing-AVD branch, does NOT re-run avdmanager, and repairs sidecar cleanly!
    retry = driver.ensure_device(spec)
    assert retry.ok is True, retry.detail
    assert retry.data["created"] is False
    assert retry.data["metadata_repaired"] is True
    assert retry.data["sdk_root"] == str(sdk)
    assert avdmanager_calls.read_text() == "1"
    sidecars = list((paths.home / "android" / "avd-meta").glob("pixel-enospc-*.json"))
    assert len(sidecars) == 1


def test_system_image_scan_applies_budget_before_sorting_and_warns_on_truncation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Enforce visit budget while iterating os.scandir BEFORE sorting and warn on truncation."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script="""
            import sys
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                sys.exit(0)
            sys.exit(1)
        """,
        system_images=(),
    )
    sys_img_root = sdk / "system-images"
    sys_img_root.mkdir(parents=True)
    for idx in range(10):
        (sys_img_root / f"android-{25 + idx}").mkdir()

    monkeypatch.setattr(android_mod, "_MAX_SYSTEM_IMAGE_SCAN_ENTRIES", 3)

    real_scandir = os.scandir
    yielded_counts: dict[str, int] = {}

    class _CountingScandir:
        def __init__(self, target: Any) -> None:
            self._key = str(target)
            self._ctx = real_scandir(target)

        def __enter__(self) -> _CountingScandir:
            self._it = self._ctx.__enter__()
            return self

        def __exit__(self, *args: Any) -> None:
            self._ctx.__exit__(*args)

        def __iter__(self) -> _CountingScandir:
            return self

        def __next__(self) -> os.DirEntry[str]:
            item = next(self._it)
            yielded_counts[self._key] = yielded_counts.get(self._key, 0) + 1
            return item

    monkeypatch.setattr(android_mod.os, "scandir", _CountingScandir)

    manifest = AndroidDriver(paths=paths, sdk_root=sdk, kvm_device=kvm_dev).probe_capabilities()
    # Stopping at budget=3 reads at most 4 entries (3 kept + 1 sentinel detecting truncation),
    # NEVER all 10 entries in sys_img_root!
    assert yielded_counts[str(sys_img_root)] == 4
    assert manifest.status is NodeStatus.DEGRADED
    assert any("limit" in w.lower() and "incomplete" in w.lower() for w in manifest.warnings)


def test_saved_sdk_metadata_is_scoped_to_avd_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Same-named AVDs in different ANDROID_AVD_HOME dirs must NOT share SDK sidecar metadata."""
    shared_simbox = SimboxPaths(home=tmp_path / "shared-simbox")
    avd_home_1 = tmp_path / "avd-home-1"
    avd_home_2 = tmp_path / "avd-home-2"
    avd_home_1.mkdir()
    avd_home_2.mkdir()
    launch_env_file = tmp_path / "boot_env.json"

    sdk_1 = tmp_path / "sdk-1"
    sdk_2 = tmp_path / "sdk-2"

    for sdk_root in (sdk_1, sdk_2):
        _make_sdk_layout(
            sdk_root,
            emulator_script=f"""
                import json, os, pathlib, sys, time
                avd_dir = pathlib.Path(os.environ["ANDROID_AVD_HOME"])
                if "-list-avds" in sys.argv:
                    for ini in sorted(avd_dir.glob("*.ini")):
                        print(ini.stem)
                    sys.exit(0)
                tmp_env = pathlib.Path({str(launch_env_file)!r} + f".{{os.getpid()}}.tmp")
                tmp_env.write_text(
                    json.dumps({{
                        "android_home": os.environ.get("ANDROID_HOME"),
                        "android_sdk_root": os.environ.get("ANDROID_SDK_ROOT"),
                    }}),
                    encoding="utf-8",
                )
                os.replace(tmp_env, {str(launch_env_file)!r})
                time.sleep(30.0)
            """,
            adb_script=f"""
                import pathlib, sys
                args = sys.argv[1:]
                booted = pathlib.Path({str(launch_env_file)!r}).exists()
                if args == ["devices", "-l"]:
                    print("List of devices attached")
                    if booted:
                        print("emulator-5554          device transport_id:1")
                    sys.exit(0)
                if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                    print("pixel-shared\\nOK")
                    sys.exit(0)
                if args == ["-s", "emulator-5554", "shell", "getprop", "sys.boot_completed"]:
                    print("1")
                    sys.exit(0)
                sys.exit(1)
            """,
            avdmanager_script="""
                import os, pathlib, sys
                avd_home = pathlib.Path(os.environ["ANDROID_AVD_HOME"])
                avd_dir = avd_home / "pixel-shared.avd"
                avd_dir.mkdir(parents=True, exist_ok=True)
                (avd_home / "pixel-shared.ini").write_text(
                    f"path={avd_dir}\\ntarget=android-35\\n", encoding="utf-8"
                )
                (avd_dir / "config.ini").write_text(
                    "hw.device.name=pixel_8\\n"
                    "image.sysdir.1=system-images/android-35/google_apis/x86_64/\\n",
                    encoding="utf-8",
                )
                sys.exit(0)
            """,
            system_images=(("android-35", "google_apis", "x86_64"),),
        )

    spec = DeviceSpec(
        name="pixel-shared", platform="android", preset="pixel_8", runtime="android-35"
    )

    # Create pixel-shared in avd_home_1 using sdk_1
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home_1))
    res_1 = AndroidDriver(paths=shared_simbox, sdk_root=sdk_1).ensure_device(spec)
    assert res_1.ok is True, res_1.detail
    assert res_1.data["sdk_root"] == str(sdk_1)

    # Create pixel-shared in avd_home_2 using sdk_2 (same SIMBOX_HOME!)
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home_2))
    res_2 = AndroidDriver(paths=shared_simbox, sdk_root=sdk_2).ensure_device(spec)
    assert res_2.ok is True, res_2.detail
    assert res_2.data["sdk_root"] == str(sdk_2)

    # Two distinct directory-scoped sidecar files exist
    sidecars = list((shared_simbox.home / "android" / "avd-meta").glob("pixel-shared-*.json"))
    assert len(sidecars) == 2

    # Booting avd_home_2 MUST use sdk_2 (NOT avd_home_1's sdk_1!)
    boot_2 = AndroidDriver(
        paths=shared_simbox, sdk_root=sdk_2, boot_timeout=10.0, poll_interval=0.05
    ).boot_device("pixel-shared")
    pid_2 = boot_2.data.get("pid")
    try:
        assert boot_2.ok is True, boot_2.detail
        assert boot_2.data["sdk_root"] == str(sdk_2)
        env_2 = json.loads(launch_env_file.read_text(encoding="utf-8"))
        assert env_2["android_home"] == str(sdk_2)
    finally:
        if isinstance(pid_2, int):
            with contextlib.suppress(OSError):
                os.killpg(pid_2, signal.SIGKILL)

    # Booting avd_home_1 MUST use sdk_1
    launch_env_file.unlink()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home_1))
    boot_1 = AndroidDriver(
        paths=shared_simbox, sdk_root=sdk_1, boot_timeout=10.0, poll_interval=0.05
    ).boot_device("pixel-shared")
    pid_1 = boot_1.data.get("pid")
    try:
        assert boot_1.ok is True, boot_1.detail
        assert boot_1.data["sdk_root"] == str(sdk_1)
        env_1 = json.loads(launch_env_file.read_text(encoding="utf-8"))
        assert env_1["android_home"] == str(sdk_1)
    finally:
        if isinstance(pid_1, int):
            with contextlib.suppress(OSError):
                os.killpg(pid_1, signal.SIGKILL)


def test_image_sysdir_entries_follow_emulator_numeric_search_order(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """image.sysdir.1 takes precedence over image.sysdir.2 even if .2 appears first."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    avd_home = tmp_path / "avd-home"
    avd_home.mkdir()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))

    (avd_home / "pixel-order.ini").write_text("target=android-34\n", encoding="utf-8")
    avd_dir = avd_home / "pixel-order.avd"
    avd_dir.mkdir()
    (avd_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\n"
        "image.sysdir.2=system-images/android-35/google_apis/x86_64/\n"
        "image.sysdir.1=system-images/android-34/google_apis/x86_64/\n",
        encoding="utf-8",
    )

    meta = android_mod._read_avd_metadata_from_disk(
        "pixel-order", env={"ANDROID_AVD_HOME": str(avd_home)}
    )
    assert meta.runtime == "android-34"
    assert meta.package_id == "system-images;android-34;google_apis;x86_64"
    assert meta.sysdir_rel == "system-images/android-34/google_apis/x86_64"

    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script="import sys; print('pixel-order'); sys.exit(0)\n",
        adb_script="import sys; print('List of devices attached'); sys.exit(0)\n",
        avdmanager_script="import sys; sys.exit(99)\n",
        system_images=(
            ("android-34", "google_apis", "x86_64"),
            ("android-35", "google_apis", "x86_64"),
        ),
    )
    driver = AndroidDriver(paths=paths, sdk_root=sdk)

    # Requesting android-35 MUST conflict because emulator boots image.sysdir.1 (android-34)
    conflict_35 = driver.ensure_device(
        DeviceSpec(name="pixel-order", platform="android", preset="pixel_8", runtime="android-35")
    )
    assert conflict_35.ok is False
    assert conflict_35.data["conflict"] is True
    assert conflict_35.data["conflict_field"] == "runtime"
    assert conflict_35.data["actual_runtime"] == "android-34"

    # Requesting android-34 or matching package succeeds
    ok_34 = driver.ensure_device(
        DeviceSpec(
            name="pixel-order",
            platform="android",
            preset="pixel_8",
            runtime="system-images;android-34;google_apis;x86_64",
        )
    )
    assert ok_34.ok is True, ok_34.detail


def test_boot_device_preexisting_replaced_by_unbooted_same_avd_does_not_report_already_running(
    tmp_path: Path,
) -> None:
    """If serial moves to a new attachment (transport_id 1 -> 2) of the SAME AVD, fail rebound."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    boot_read_done = tmp_path / "boot_read_done.flag"
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script="import sys; sys.exit(99)\n",
        adb_script=f"""
            import pathlib, sys
            args = sys.argv[1:]
            flag = pathlib.Path({str(boot_read_done)!r})
            if args == ["devices", "-l"]:
                print("List of devices attached")
                if not flag.exists():
                    # Original attachment transport_id:1
                    print("emulator-5554          device transport_id:1")
                else:
                    # Replaced by a NEW unbooted attachment of the SAME AVD (transport_id:2)!
                    print("emulator-5554          device transport_id:2")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                # Both old and new attachments have the SAME AVD name!
                print("pixel-same")
                print("OK")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "shell", "getprop", "sys.boot_completed"]:
                # Old attachment returns booted=1, then immediately swaps to unbooted transport 2
                flag.write_text("swapped", encoding="utf-8")
                print("1")
                sys.exit(0)
            sys.exit(1)
        """,
    )

    driver = AndroidDriver(paths=paths, sdk_root=sdk, boot_timeout=5.0, poll_interval=0.02)
    res = driver.boot_device("pixel-same")

    assert res.ok is False
    assert res.data["serial"] == "emulator-5554"
    assert res.data["serial_rebound"] is True
    assert res.data["expected_transport_id"] == "1"
    assert res.data["actual_transport_id"] == "2"
    assert res.data["lifecycle_transition"] == "noop"
    assert res.data["did_transition"] is False
    assert res.data["partial_boot"] is False


# ---------------------------------------------------------------------------
# PR #66 Round 4 Review Regression Tests
# ---------------------------------------------------------------------------


def test_image_sysdir_ignores_oversized_and_unsupported_indexes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Oversized (4,301-digit) or unsupported image.sysdir indexes must not raise ValueError."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    avd_home = tmp_path / "avd-home"
    avd_home.mkdir()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))

    (avd_home / "pixel-huge-idx.ini").write_text("target=android-35\n", encoding="utf-8")
    avd_dir = avd_home / "pixel-huge-idx.avd"
    avd_dir.mkdir()
    huge_index = "9" * 4301
    config_text = (
        "hw.device.name=pixel_8\n"
        f"image.sysdir.{huge_index}=system-images/android-34/google_apis/x86_64/\n"
        "image.sysdir.0=system-images/android-33/google_apis/x86_64/\n"
        "image.sysdir.999=system-images/android-33/google_apis/x86_64/\n"
        "image.sysdir.1=system-images/android-35/google_apis/x86_64/\n"
    )
    assert len(config_text.encode("utf-8")) < android_mod._MAX_INI_FILE_BYTES
    (avd_dir / "config.ini").write_text(config_text, encoding="utf-8")

    meta = android_mod._read_avd_metadata_from_disk(
        "pixel-huge-idx", env={"ANDROID_AVD_HOME": str(avd_home)}
    )
    assert meta.runtime == "android-35"
    assert meta.package_id == "system-images;android-35;google_apis;x86_64"

    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script="import sys; print('pixel-huge-idx'); sys.exit(0)\n",
        adb_script="import sys; print('List of devices attached'); sys.exit(0)\n",
        avdmanager_script="import sys; sys.exit(99)\n",
        system_images=(("android-35", "google_apis", "x86_64"),),
    )
    res = AndroidDriver(paths=paths, sdk_root=sdk).ensure_device(
        DeviceSpec(
            name="pixel-huge-idx", platform="android", preset="pixel_8", runtime="android-35"
        )
    )
    assert res.ok is True, res.detail


def test_image_sysdir_prefers_existing_image_directory_in_numeric_order(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Skip missing image.sysdir.1 and choose installed image.sysdir.2 under sdk_root."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()
    avd_home = tmp_path / "avd-home"
    avd_home.mkdir()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))

    (avd_home / "pixel-fallback.ini").write_text("target=android-34\n", encoding="utf-8")
    avd_dir = avd_home / "pixel-fallback.avd"
    avd_dir.mkdir()
    (avd_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\n"
        "image.sysdir.1=system-images/android-34/google_apis/x86_64/\n"
        "image.sysdir.2=system-images/android-35/google_apis/x86_64/\n",
        encoding="utf-8",
    )

    # SDK installs ONLY android-35 (image.sysdir.1 android-34 is missing!)
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        with_avdmanager=False,
        emulator_script="""
            import sys
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                print("pixel-fallback")
                sys.exit(0)
            sys.exit(1)
        """,
        adb_script="import sys; print('List of devices attached'); sys.exit(0)\n",
        system_images=(("android-35", "google_apis", "x86_64"),),
    )

    driver = AndroidDriver(paths=paths, sdk_root=sdk, kvm_device=kvm_dev)

    # Since android-34 is missing and android-35 exists, AVD resolves to android-35!
    ok_35 = driver.ensure_device(
        DeviceSpec(
            name="pixel-fallback", platform="android", preset="pixel_8", runtime="android-35"
        )
    )
    assert ok_35.ok is True, ok_35.detail

    conflict_34 = driver.ensure_device(
        DeviceSpec(
            name="pixel-fallback", platform="android", preset="pixel_8", runtime="android-34"
        )
    )
    assert conflict_34.ok is False
    assert conflict_34.data["conflict"] is True
    assert conflict_34.data["actual_runtime"] == "android-35"

    manifest_35 = driver.probe_capabilities()
    assert manifest_35.supported_runtimes == (
        "android-35",
        "system-images;android-35;google_apis;x86_64",
    )

    # Once android-34 IS installed, image.sysdir.1 takes numeric precedence over image.sysdir.2!
    _make_complete_system_image(sdk, "android-34", "google_apis", "x86_64")
    ok_34 = driver.ensure_device(
        DeviceSpec(
            name="pixel-fallback", platform="android", preset="pixel_8", runtime="android-34"
        )
    )
    assert ok_34.ok is True, ok_34.detail
    conflict_35 = driver.ensure_device(
        DeviceSpec(
            name="pixel-fallback", platform="android", preset="pixel_8", runtime="android-35"
        )
    )
    assert conflict_35.ok is False
    assert conflict_35.data["actual_runtime"] == "android-34"


def test_boot_device_retries_preexisting_after_duplicate_child_exits_and_transient_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Deterministically enter post-exit branch, retry transient ADB errors, or fail fast."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    real_popen = subprocess.Popen

    class _ExitedPopen:
        pid = 737373

        def __init__(self, exit_code: int) -> None:
            self._rc = exit_code

        def poll(self) -> int:
            return self._rc

        def terminate(self) -> None:
            pass

        def kill(self) -> None:
            pass

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            return self._rc

    exit_code_box = [1]

    def _controlled_popen(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        if isinstance(cmd, (list, tuple)) and "-avd" in cmd:
            return _ExitedPopen(exit_code_box[0])
        return real_popen(cmd, *args, **kwargs)

    monkeypatch.setattr(android_mod.subprocess, "Popen", _controlled_popen)
    monkeypatch.setattr(android_mod.os, "killpg", lambda _pid, _sig: None)

    # 1. Duplicate child already exited on first poll(); post-exit recheck hits transient errors
    # in both _resolve_avd_serial_map and _confirm_preexisting_attachments, then confirms original!
    devices_calls_1 = tmp_path / "devices_calls_1.txt"
    sdk_1 = tmp_path / "sdk-1"
    _make_sdk_layout(
        sdk_1,
        emulator_script="""
            import sys
            if "-list-avds" in sys.argv:
                print("pixel-dup-exit")
                sys.exit(0)
            sys.exit(99)
        """,
        adb_script=f"""
            import pathlib, sys
            args = sys.argv[1:]
            cnt = pathlib.Path({str(devices_calls_1)!r})
            if args == ["devices", "-l"]:
                n = int(cnt.read_text()) if cnt.exists() else 0
                n += 1
                cnt.write_text(str(n))
                if n == 1:
                    # Pre-spawn Step 1: unresolved attachment transport_id:1
                    print("List of devices attached")
                    print("emulator-5554          device transport_id:1")
                    sys.exit(0)
                if n == 2:
                    # First post-exit recheck fails transiently!
                    sys.stderr.write("error: adb server restarting\\n")
                    sys.exit(1)
                if n == 4:
                    # Also fail transiently during _confirm_preexisting_attachments once!
                    sys.stderr.write("error: transient confirm error\\n")
                    sys.exit(1)
                print("List of devices attached")
                print("emulator-5554          device transport_id:1")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                n = int(cnt.read_text()) if cnt.exists() else 0
                if n <= 1:
                    sys.stderr.write("error: timeout\\n")
                    sys.exit(1)
                print("pixel-dup-exit\\nOK")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "shell", "getprop", "sys.boot_completed"]:
                print("1")
                sys.exit(0)
            sys.exit(1)
        """,
    )
    driver_1 = AndroidDriver(paths=paths, sdk_root=sdk_1, boot_timeout=10.0, poll_interval=0.02)
    recheck_calls_1 = 0
    real_recheck_1 = driver_1._recheck_preexisting_after_child_exit

    def _spy_recheck_1(*args: Any, **kwargs: Any) -> Any:
        nonlocal recheck_calls_1
        recheck_calls_1 += 1
        return real_recheck_1(*args, **kwargs)

    monkeypatch.setattr(driver_1, "_recheck_preexisting_after_child_exit", _spy_recheck_1)

    res_1 = driver_1.boot_device("pixel-dup-exit")
    assert recheck_calls_1 == 1
    assert res_1.ok is True, res_1.detail
    assert res_1.data["serial"] == "emulator-5554"
    assert res_1.data["lifecycle_transition"] == "already_running"
    assert res_1.data["already_booted"] is True
    assert res_1.data["did_transition"] is False
    assert res_1.data["redundant_spawn_cleaned"] is True

    # 2. Successful post-exit recheck rules out original attachment -> preserves early-exit error!
    exit_code_box[0] = 42
    devices_calls_2 = tmp_path / "devices_calls_2.txt"
    sdk_2 = tmp_path / "sdk-2"
    _make_sdk_layout(
        sdk_2,
        emulator_script="""
            import sys
            if "-list-avds" in sys.argv:
                print("pixel-crash")
                sys.exit(0)
            sys.exit(99)
        """,
        adb_script=f"""
            import pathlib, sys
            args = sys.argv[1:]
            cnt = pathlib.Path({str(devices_calls_2)!r})
            if args == ["devices", "-l"]:
                n = int(cnt.read_text()) if cnt.exists() else 0
                n += 1
                cnt.write_text(str(n))
                print("List of devices attached")
                if n == 1:
                    # Pre-spawn Step 1: unrelated unresolved attachment transport_id:1
                    print("emulator-5554          device transport_id:1")
                # Post-exit Step 4: successful inventory shows transport_id:1 is gone!
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                sys.stderr.write("error: timeout\\n")
                sys.exit(1)
            sys.exit(1)
        """,
    )
    driver_2 = AndroidDriver(paths=paths, sdk_root=sdk_2, boot_timeout=10.0, poll_interval=0.02)
    recheck_calls_2 = 0
    real_recheck_2 = driver_2._recheck_preexisting_after_child_exit

    def _spy_recheck_2(*args: Any, **kwargs: Any) -> Any:
        nonlocal recheck_calls_2
        recheck_calls_2 += 1
        return real_recheck_2(*args, **kwargs)

    monkeypatch.setattr(driver_2, "_recheck_preexisting_after_child_exit", _spy_recheck_2)

    res_2 = driver_2.boot_device("pixel-crash")
    assert recheck_calls_2 == 1
    assert res_2.ok is False
    assert res_2.data["partial_boot"] is True
    assert res_2.data["timed_out"] is False
    assert "exited early (exit 42)" in res_2.detail


def test_image_sysdir_preserves_configured_absolute_path_precedence_and_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Check absolute image.sysdir.1 at its actual path before falling back to image.sysdir.2."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()
    avd_home = tmp_path / "avd-home"
    avd_home.mkdir()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))

    # Separate external SDK holding ONLY android-34 (not in configured sdk_root!)
    external_sdk = tmp_path / "external-sdk"
    abs_34_dir = _make_complete_system_image(external_sdk, "android-34", "google_apis", "x86_64")

    # Configured SDK holding ONLY android-35
    configured_sdk = tmp_path / "configured-sdk"
    _make_sdk_layout(
        configured_sdk,
        with_avdmanager=False,
        emulator_script="""
            import sys
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                print("pixel-abs")
                sys.exit(0)
            sys.exit(1)
        """,
        adb_script="import sys; print('List of devices attached'); sys.exit(0)\n",
        system_images=(("android-35", "google_apis", "x86_64"),),
    )

    (avd_home / "pixel-abs.ini").write_text("target=android-34\n", encoding="utf-8")
    avd_dir = avd_home / "pixel-abs.avd"
    avd_dir.mkdir()
    # Entry 1 is an EXISTING absolute android-34 path; entry 2 is an existing relative android-35!
    (avd_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\n"
        f"image.sysdir.1={abs_34_dir}/\n"
        "image.sysdir.2=system-images/android-35/google_apis/x86_64/\n",
        encoding="utf-8",
    )

    driver = AndroidDriver(paths=paths, sdk_root=configured_sdk, kvm_device=kvm_dev)

    # Entry 1 (absolute android-34) EXISTS at its configured location -> MUST win over entry 2!
    conflict_35 = driver.ensure_device(
        DeviceSpec(name="pixel-abs", platform="android", preset="pixel_8", runtime="android-35")
    )
    assert conflict_35.ok is False
    assert conflict_35.data["conflict"] is True
    assert conflict_35.data["actual_runtime"] == "android-34"

    ok_34 = driver.ensure_device(
        DeviceSpec(name="pixel-abs", platform="android", preset="pixel_8", runtime="android-34")
    )
    assert ok_34.ok is True, ok_34.detail

    manifest_34 = driver.probe_capabilities()
    assert manifest_34.supported_runtimes == (
        "android-34",
        "system-images;android-34;google_apis;x86_64",
    )

    # Once absolute entry 1 is actually MISSING, fall back cleanly to relative entry 2 (android-35)!
    missing_abs_34 = (
        tmp_path / "missing-sdk" / "system-images" / "android-34" / "google_apis" / "x86_64"
    )
    (avd_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\n"
        f"image.sysdir.1={missing_abs_34}/\n"
        "image.sysdir.2=system-images/android-35/google_apis/x86_64/\n",
        encoding="utf-8",
    )
    ok_35 = driver.ensure_device(
        DeviceSpec(name="pixel-abs", platform="android", preset="pixel_8", runtime="android-35")
    )
    assert ok_35.ok is True, ok_35.detail

    # Missing absolute entry 1 + existing absolute entry 2 resolves even with empty sdk_roots!
    abs_35_dir = configured_sdk / "system-images" / "android-35" / "google_apis" / "x86_64"
    (avd_dir / "config.ini").write_text(
        f"hw.device.name=pixel_8\nimage.sysdir.1={missing_abs_34}/\nimage.sysdir.2={abs_35_dir}/\n",
        encoding="utf-8",
    )
    meta_no_roots = android_mod._read_avd_metadata_from_disk(
        "pixel-abs", env={"ANDROID_AVD_HOME": str(avd_home)}, sdk_roots=()
    )
    assert meta_no_roots.runtime == "android-35"
    assert meta_no_roots.package_id == "system-images;android-35;google_apis;x86_64"


# ---------------------------------------------------------------------------
# PR #66 Round 6 Review Regression Tests
# ---------------------------------------------------------------------------


def test_image_sysdir_resolves_boot_files_without_source_properties_and_flags_split_conflict(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ignore source.properties for AVD runtime precedence; flag split boot files as unverified."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()
    avd_home = tmp_path / "avd-home"
    avd_home.mkdir()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))

    configured_sdk = tmp_path / "configured-sdk"
    _make_sdk_layout(
        configured_sdk,
        with_avdmanager=False,
        emulator_script="""
            import sys
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                print("pixel-boot-order")
                sys.exit(0)
            sys.exit(1)
        """,
        adb_script="import sys; print('List of devices attached'); sys.exit(0)\n",
        system_images=(("android-35", "google_apis", "x86_64"),),
    )

    avd_dir = avd_home / "pixel-boot-order.avd"
    avd_dir.mkdir()
    driver = AndroidDriver(paths=paths, sdk_root=configured_sdk, kvm_device=kvm_dev)

    # 1. image.sysdir.1 has all boot files (system.img, ramdisk.img, kernel-ranchu) WITHOUT
    #    source.properties; image.sysdir.2 is a complete API 35 SDK package.
    #    The emulator boots API 34, so Simbox MUST select API 34 and reject API 35.
    no_props_34 = (
        tmp_path / "external-no-props" / "system-images" / "android-34" / "google_apis" / "x86_64"
    )
    no_props_34.mkdir(parents=True)
    (no_props_34 / "system.img").write_bytes(b"api34-system")
    (no_props_34 / "ramdisk.img").write_bytes(b"api34-ramdisk")
    (no_props_34 / "kernel-ranchu").write_bytes(b"api34-kernel")

    (avd_home / "pixel-boot-order.ini").write_text("target=android-35\n", encoding="utf-8")
    (avd_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\n"
        f"image.sysdir.1={no_props_34}/\n"
        "image.sysdir.2=system-images/android-35/google_apis/x86_64/\n",
        encoding="utf-8",
    )

    conflict_35 = driver.ensure_device(
        DeviceSpec(
            name="pixel-boot-order",
            platform="android",
            preset="pixel_8",
            runtime="android-35",
        )
    )
    assert conflict_35.ok is False
    assert conflict_35.data["conflict"] is True
    assert conflict_35.data["actual_runtime"] == "android-34"

    ok_34 = driver.ensure_device(
        DeviceSpec(
            name="pixel-boot-order",
            platform="android",
            preset="pixel_8",
            runtime="android-34",
        )
    )
    assert ok_34.ok is True, ok_34.detail

    manifest_34 = driver.probe_capabilities()
    assert manifest_34.supported_runtimes == (
        "android-34",
        "system-images;android-34;google_apis;x86_64",
    )
    assert manifest_34.memory_gb == 16.0
    assert manifest_34.cpu_cores == 8

    # 2. Split boot files: image.sysdir.1 has ONLY system.img (API 34, no source.properties,
    #    no ramdisk/kernel) while image.sysdir.2 provides ramdisk.img + kernel-ranchu (API 35).
    #    Even with target=android-35 in pointer .ini, conflicting boot files MUST be unverified.
    split_34 = (
        tmp_path / "external-split" / "system-images" / "android-34" / "google_apis" / "x86_64"
    )
    split_34.mkdir(parents=True)
    (split_34 / "system.img").write_bytes(b"api34-system-only")

    (avd_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\n"
        f"image.sysdir.1={split_34}/\n"
        "image.sysdir.2=system-images/android-35/google_apis/x86_64/\n",
        encoding="utf-8",
    )

    split_35 = driver.ensure_device(
        DeviceSpec(
            name="pixel-boot-order",
            platform="android",
            preset="pixel_8",
            runtime="android-35",
        )
    )
    assert split_35.ok is False
    assert split_35.data["conflict"] is True
    assert split_35.data["actual_runtime"] is None
    assert "conflicting runtime evidence" in split_35.detail

    split_34_res = driver.ensure_device(
        DeviceSpec(
            name="pixel-boot-order",
            platform="android",
            preset="pixel_8",
            runtime="android-34",
        )
    )
    assert split_34_res.ok is False
    assert split_34_res.data["conflict"] is True
    assert split_34_res.data["actual_runtime"] is None

    manifest_split = driver.probe_capabilities()
    assert manifest_split.supported_runtimes == ()

    # 3. Missing (or empty) first path still falls back cleanly to complete image.sysdir.2 (API 35).
    empty_34 = (
        tmp_path / "external-empty" / "system-images" / "android-34" / "google_apis" / "x86_64"
    )
    empty_34.mkdir(parents=True)
    (avd_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\n"
        f"image.sysdir.1={empty_34}/\n"
        "image.sysdir.2=system-images/android-35/google_apis/x86_64/\n",
        encoding="utf-8",
    )
    ok_empty_fallback = driver.ensure_device(
        DeviceSpec(
            name="pixel-boot-order",
            platform="android",
            preset="pixel_8",
            runtime="android-35",
        )
    )
    assert ok_empty_fallback.ok is True, ok_empty_fallback.detail

    missing_34 = (
        tmp_path / "external-missing" / "system-images" / "android-34" / "google_apis" / "x86_64"
    )
    (avd_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\n"
        f"image.sysdir.1={missing_34}/\n"
        "image.sysdir.2=system-images/android-35/google_apis/x86_64/\n",
        encoding="utf-8",
    )
    ok_missing_fallback = driver.ensure_device(
        DeviceSpec(
            name="pixel-boot-order",
            platform="android",
            preset="pixel_8",
            runtime="android-35",
        )
    )
    assert ok_missing_fallback.ok is True, ok_missing_fallback.detail
    manifest_35 = driver.probe_capabilities()
    assert manifest_35.supported_runtimes == (
        "android-35",
        "system-images;android-35;google_apis;x86_64",
    )


# ---------------------------------------------------------------------------
# PR #66 Round 7 Review Regression Tests
# ---------------------------------------------------------------------------


def test_boot_files_verified_against_single_sdk_root_for_ensure_sidecar_and_boot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Evaluate each candidate SDK root independently; never combine boot files across roots."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()
    avd_home = tmp_path / "avd-home"
    avd_home.mkdir()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))

    launch_env_file = tmp_path / "launch_env.json"
    sdk_a = tmp_path / "sdk-a"
    sdk_b = tmp_path / "sdk-b"

    # Root A: emulator + adb + complete API 35 at image.sysdir.2 + ONLY system.img at API 34
    _make_sdk_layout(
        sdk_a,
        with_avdmanager=False,
        emulator_script=f"""
            import json, os, pathlib, sys, time
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                print("pixel-roots")
                sys.exit(0)
            tmp_env = pathlib.Path({str(launch_env_file)!r} + f".{{os.getpid()}}.tmp")
            tmp_env.write_text(
                json.dumps({{
                    "android_home": os.environ.get("ANDROID_HOME"),
                    "android_sdk_root": os.environ.get("ANDROID_SDK_ROOT"),
                }}),
                encoding="utf-8",
            )
            os.replace(tmp_env, {str(launch_env_file)!r})
            time.sleep(30.0)
        """,
        adb_script=f"""
            import pathlib, sys
            args = sys.argv[1:]
            booted = pathlib.Path({str(launch_env_file)!r}).exists()
            if args == ["devices", "-l"]:
                print("List of devices attached")
                if booted:
                    print("emulator-5554          device transport_id:1")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                print("pixel-roots")
                print("OK")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "shell", "getprop", "sys.boot_completed"]:
                print("1")
                sys.exit(0)
            sys.exit(1)
        """,
        system_images=(("android-35", "google_apis", "x86_64"),),
    )
    a_34 = sdk_a / "system-images" / "android-34" / "google_apis" / "x86_64"
    a_34.mkdir(parents=True)
    (a_34 / "system.img").write_bytes(b"root-a-api34-system-only")

    # Root B: ONLY ramdisk.img + kernel-ranchu at API 34 (NO system.img!)
    b_34 = sdk_b / "system-images" / "android-34" / "google_apis" / "x86_64"
    b_34.mkdir(parents=True)
    (b_34 / "ramdisk.img").write_bytes(b"root-b-api34-ramdisk")
    (b_34 / "kernel-ranchu").write_bytes(b"root-b-api34-kernel")

    (avd_home / "pixel-roots.ini").write_text("target=android-34\n", encoding="utf-8")
    avd_dir = avd_home / "pixel-roots.avd"
    avd_dir.mkdir()
    (avd_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\n"
        "image.sysdir.1=system-images/android-34/google_apis/x86_64/\n"
        "image.sysdir.2=system-images/android-35/google_apis/x86_64/\n",
        encoding="utf-8",
    )

    # 1. Neither Root A (conflicting API 34 system.img + API 35 ramdisk/kernel) nor Root B
    #    (incomplete API 34 missing system.img) can boot API 34 on its own.
    #    Test BOTH root priority orderings!
    for primary_root, secondary_root in ((sdk_a, sdk_b), (sdk_b, sdk_a)):
        monkeypatch.setenv("ANDROID_HOME", str(primary_root))
        monkeypatch.setenv("ANDROID_SDK_ROOT", str(secondary_root))
        driver = AndroidDriver(
            paths=paths,
            kvm_device=kvm_dev,
            boot_timeout=10.0,
            poll_interval=0.05,
        )
        res_34 = driver.ensure_device(
            DeviceSpec(
                name="pixel-roots",
                platform="android",
                preset="pixel_8",
                runtime="android-34",
            )
        )
        assert res_34.ok is False
        assert res_34.data["conflict"] is True
        assert res_34.data["actual_runtime"] is None

        res_35 = driver.ensure_device(
            DeviceSpec(
                name="pixel-roots",
                platform="android",
                preset="pixel_8",
                runtime="android-35",
            )
        )
        assert res_35.ok is False
        assert res_35.data["conflict"] is True
        assert res_35.data["actual_runtime"] is None

        manifest_bad = driver.probe_capabilities()
        assert manifest_bad.supported_runtimes == ()

    # 2. Once Root B has all API 34 boot files (even without source.properties), Root B is the
    #    single verified root while Root A remains conflicting: ensure_device(), sidecar repair,
    #    probe_capabilities(), and boot_device() MUST all select Root B!
    (b_34 / "system.img").write_bytes(b"root-b-api34-system")
    monkeypatch.setenv("ANDROID_HOME", str(sdk_a))
    monkeypatch.setenv("ANDROID_SDK_ROOT", str(sdk_b))
    driver_ok = AndroidDriver(
        paths=paths,
        kvm_device=kvm_dev,
        boot_timeout=10.0,
        poll_interval=0.05,
    )

    reject_35 = driver_ok.ensure_device(
        DeviceSpec(
            name="pixel-roots",
            platform="android",
            preset="pixel_8",
            runtime="android-35",
        )
    )
    assert reject_35.ok is False
    assert reject_35.data["conflict"] is True
    assert reject_35.data["actual_runtime"] == "android-34"

    accept_34 = driver_ok.ensure_device(
        DeviceSpec(
            name="pixel-roots",
            platform="android",
            preset="pixel_8",
            runtime="android-34",
        )
    )
    assert accept_34.ok is True, accept_34.detail
    assert accept_34.data["metadata_repaired"] is True
    assert accept_34.data["sdk_root"] == str(sdk_b)

    manifest_ok = driver_ok.probe_capabilities()
    assert manifest_ok.supported_runtimes == (
        "android-34",
        "system-images;android-34;google_apis;x86_64",
    )

    boot_res = driver_ok.boot_device("pixel-roots")
    pid = boot_res.data.get("pid")
    try:
        assert boot_res.ok is True, boot_res.detail
        assert boot_res.data["sdk_root"] == str(sdk_b)
        launch_env = json.loads(launch_env_file.read_text(encoding="utf-8"))
        assert launch_env["android_home"] == str(sdk_b)
        assert launch_env["android_sdk_root"] == str(sdk_b)
    finally:
        if isinstance(pid, int):
            with contextlib.suppress(OSError):
                os.killpg(pid, signal.SIGKILL)


def test_unidentified_boot_files_do_not_fall_back_to_pointer_target(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reject pointer target= override when a winning boot-file path has no parsed runtime."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()
    avd_home = tmp_path / "avd-home"
    avd_home.mkdir()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))

    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        with_avdmanager=False,
        emulator_script="""
            import sys
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                print("pixel-custom")
                sys.exit(0)
            sys.exit(1)
        """,
        adb_script="import sys; print('List of devices attached'); sys.exit(0)\n",
        system_images=(),
    )

    (avd_home / "pixel-custom.ini").write_text("target=android-35\n", encoding="utf-8")
    avd_dir = avd_home / "pixel-custom.avd"
    avd_dir.mkdir()
    driver = AndroidDriver(paths=paths, sdk_root=sdk, kvm_device=kvm_dev)

    # 1. Absolute custom path containing boot files (no system-images/android-XX segment):
    #    MUST be reported as unverified rather than trusting pointer target=android-35.
    custom_abs = tmp_path / "images" / "custom"
    custom_abs.mkdir(parents=True)
    (custom_abs / "system.img").write_bytes(b"api34-system")
    (custom_abs / "ramdisk.img").write_bytes(b"api34-ramdisk")
    (custom_abs / "kernel-ranchu").write_bytes(b"api34-kernel")

    (avd_dir / "config.ini").write_text(
        f"hw.device.name=pixel_8\nimage.sysdir.1={custom_abs}/\n",
        encoding="utf-8",
    )

    abs_res = driver.ensure_device(
        DeviceSpec(
            name="pixel-custom",
            platform="android",
            preset="pixel_8",
            runtime="android-35",
        )
    )
    assert abs_res.ok is False
    assert abs_res.data["conflict"] is True
    assert abs_res.data["actual_runtime"] is None
    assert driver.probe_capabilities().supported_runtimes == ()

    # 2. Relative custom path under sdk_root containing boot files: same fail-closed behavior.
    custom_rel = sdk / "custom-images" / "my-build"
    custom_rel.mkdir(parents=True)
    (custom_rel / "system.img").write_bytes(b"api34-system")
    (custom_rel / "ramdisk.img").write_bytes(b"api34-ramdisk")
    (custom_rel / "kernel-ranchu").write_bytes(b"api34-kernel")

    (avd_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\nimage.sysdir.1=custom-images/my-build/\n",
        encoding="utf-8",
    )

    rel_res = driver.ensure_device(
        DeviceSpec(
            name="pixel-custom",
            platform="android",
            preset="pixel_8",
            runtime="android-35",
        )
    )
    assert rel_res.ok is False
    assert rel_res.data["conflict"] is True
    assert rel_res.data["actual_runtime"] is None
    assert driver.probe_capabilities().supported_runtimes == ()

    # 3. When no configured boot-file path wins (empty/missing custom dir), preserve pointer
    #    target=android-35 metadata fallback in disk metadata and mismatch diagnostics while
    #    probe/ensure/boot consistently reject the empty boot directory.
    custom_empty = tmp_path / "images" / "empty-custom"
    custom_empty.mkdir(parents=True)
    (avd_dir / "config.ini").write_text(
        f"hw.device.name=pixel_8\nimage.sysdir.1={custom_empty}/\n",
        encoding="utf-8",
    )

    empty_meta = android_mod._read_avd_metadata_from_disk(
        "pixel-custom",
        env={"ANDROID_AVD_HOME": str(avd_home)},
        sdk_roots=(sdk,),
    )
    assert empty_meta.runtime == "android-35"
    assert empty_meta.runtime_unverified is False
    assert empty_meta.has_verified_boot_files is False

    mismatch_res = driver.ensure_device(
        DeviceSpec(
            name="pixel-custom",
            platform="android",
            preset="pixel_8",
            runtime="android-34",
        )
    )
    assert mismatch_res.ok is False
    assert mismatch_res.data["conflict_field"] == "runtime"
    assert mismatch_res.data["actual_runtime"] == "android-35"

    fallback_res = driver.ensure_device(
        DeviceSpec(
            name="pixel-custom",
            platform="android",
            preset="pixel_8",
            runtime="android-35",
        )
    )
    assert fallback_res.ok is False
    assert fallback_res.data["conflict"] is True
    assert fallback_res.data["conflict_field"] == "boot_files"
    assert fallback_res.data["actual_runtime"] == "android-35"

    manifest_empty_custom = driver.probe_capabilities()
    assert manifest_empty_custom.status is NodeStatus.DEGRADED
    assert manifest_empty_custom.supported_steps == ()
    assert manifest_empty_custom.supported_runtimes == ()


# ---------------------------------------------------------------------------
# PR #66 Round 8 Review Regression Tests
# ---------------------------------------------------------------------------


def test_mixed_absolute_system_and_relative_ramdisk_kernel_preserves_selected_sdk_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Keep selected_sdk_root when ANY winning boot-file candidate is relative."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()
    avd_home = tmp_path / "avd-home"
    avd_home.mkdir()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))

    launch_env_file = tmp_path / "launch_env.json"
    sdk_a = tmp_path / "sdk-a"
    sdk_b = tmp_path / "sdk-b"

    # Root A (first in root order): tools only, NO API 34 files.
    _make_sdk_layout(
        sdk_a,
        with_avdmanager=False,
        emulator_script=f"""
            import json, os, pathlib, sys, time
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                print("pixel-mixed")
                sys.exit(0)
            tmp_env = pathlib.Path({str(launch_env_file)!r} + f".{{os.getpid()}}.tmp")
            tmp_env.write_text(
                json.dumps({{
                    "android_home": os.environ.get("ANDROID_HOME"),
                    "android_sdk_root": os.environ.get("ANDROID_SDK_ROOT"),
                }}),
                encoding="utf-8",
            )
            os.replace(tmp_env, {str(launch_env_file)!r})
            time.sleep(30.0)
        """,
        adb_script=f"""
            import pathlib, sys
            args = sys.argv[1:]
            booted = pathlib.Path({str(launch_env_file)!r}).exists()
            if args == ["devices", "-l"]:
                print("List of devices attached")
                if booted:
                    print("emulator-5554          device transport_id:1")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                print("pixel-mixed")
                print("OK")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "shell", "getprop", "sys.boot_completed"]:
                print("1")
                sys.exit(0)
            sys.exit(1)
        """,
        system_images=(),
    )

    # Absolute entry 1 holds ONLY system.img for API 34; relative entry 2 holds ramdisk + kernel
    # for the exact same package under SDK B ONLY.
    abs_34 = tmp_path / "ext" / "system-images" / "android-34" / "google_apis" / "x86_64"
    abs_34.mkdir(parents=True)
    (abs_34 / "system.img").write_bytes(b"abs-api34-system")

    b_34 = sdk_b / "system-images" / "android-34" / "google_apis" / "x86_64"
    b_34.mkdir(parents=True)
    (b_34 / "ramdisk.img").write_bytes(b"sdkb-api34-ramdisk")
    (b_34 / "kernel-ranchu").write_bytes(b"sdkb-api34-kernel")

    (avd_home / "pixel-mixed.ini").write_text("target=android-34\n", encoding="utf-8")
    avd_dir = avd_home / "pixel-mixed.avd"
    avd_dir.mkdir()
    (avd_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\n"
        f"image.sysdir.1={abs_34}/\n"
        "image.sysdir.2=system-images/android-34/google_apis/x86_64/\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("ANDROID_HOME", str(sdk_a))
    monkeypatch.setenv("ANDROID_SDK_ROOT", str(sdk_b))
    driver = AndroidDriver(
        paths=paths,
        kvm_device=kvm_dev,
        boot_timeout=10.0,
        poll_interval=0.05,
    )

    # 1. Even with no sidecar, boot_device() MUST select SDK B (not SDK A) because entry 2
    #    supplies relative ramdisk + kernel from SDK B.
    boot_no_sidecar = driver.boot_device("pixel-mixed")
    pid_1 = boot_no_sidecar.data.get("pid")
    try:
        assert boot_no_sidecar.ok is True, boot_no_sidecar.detail
        assert boot_no_sidecar.data["sdk_root"] == str(sdk_b)
        env_1 = json.loads(launch_env_file.read_text(encoding="utf-8"))
        assert env_1["android_home"] == str(sdk_b)
        assert env_1["android_sdk_root"] == str(sdk_b)
    finally:
        if isinstance(pid_1, int):
            with contextlib.suppress(OSError):
                os.killpg(pid_1, signal.SIGKILL)

    # 2. ensure_device() accepts API 34 and persists SDK B into the sidecar.
    launch_env_file.unlink()
    ensure_res = driver.ensure_device(
        DeviceSpec(
            name="pixel-mixed",
            platform="android",
            preset="pixel_8",
            runtime="android-34",
        )
    )
    assert ensure_res.ok is True, ensure_res.detail
    assert ensure_res.data["metadata_repaired"] is True
    assert ensure_res.data["sdk_root"] == str(sdk_b)

    # 3. With SDK B removed from discovery, boot_device() still launches with SDK B via sidecar!
    monkeypatch.setenv("ANDROID_SDK_ROOT", str(sdk_a))
    boot_sidecar = driver.boot_device("pixel-mixed")
    pid_2 = boot_sidecar.data.get("pid")
    try:
        assert boot_sidecar.ok is True, boot_sidecar.detail
        assert boot_sidecar.data["sdk_root"] == str(sdk_b)
        env_2 = json.loads(launch_env_file.read_text(encoding="utf-8"))
        assert env_2["android_home"] == str(sdk_b)
        assert env_2["android_sdk_root"] == str(sdk_b)
    finally:
        if isinstance(pid_2, int):
            with contextlib.suppress(OSError):
                os.killpg(pid_2, signal.SIGKILL)

    # 4. With relative entry 2 still configured, evaluation remains root-dependent (retains sdk_a);
    #    once all configured search paths are absolute, selected_sdk_root stays None.
    (abs_34 / "ramdisk.img").write_bytes(b"abs-api34-ramdisk")
    (abs_34 / "kernel-ranchu").write_bytes(b"abs-api34-kernel")
    meta_still_has_rel = android_mod._read_avd_metadata_from_disk(
        "pixel-mixed",
        env={"ANDROID_AVD_HOME": str(avd_home)},
        sdk_roots=(sdk_a, sdk_b),
    )
    assert meta_still_has_rel.runtime == "android-34"
    assert meta_still_has_rel.selected_sdk_root == sdk_a

    (avd_dir / "config.ini").write_text(
        f"hw.device.name=pixel_8\nimage.sysdir.1={abs_34}/\n",
        encoding="utf-8",
    )
    meta_all_abs = android_mod._read_avd_metadata_from_disk(
        "pixel-mixed",
        env={"ANDROID_AVD_HOME": str(avd_home)},
        sdk_roots=(sdk_a, sdk_b),
    )
    assert meta_all_abs.runtime == "android-34"
    assert meta_all_abs.selected_sdk_root is None


def test_probe_excludes_incomplete_unverified_avd_from_boot_and_preserves_fallbacks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exclude unverified/incomplete AVDs from runnable inventory while preserving fallbacks."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()
    avd_home = tmp_path / "avd-home"
    avd_home.mkdir()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))

    avd_list_file = tmp_path / "avd_list.txt"
    avd_list_file.write_text("pixel-incomplete\n", encoding="utf-8")

    # 1. Only listed AVD has system.img ONLY (no ramdisk/kernel) and NO creatable images:
    #    probe_capabilities() MUST report DEGRADED with NO BOOT step!
    sdk_no_mgr = tmp_path / "sdk-no-mgr"
    _make_sdk_layout(
        sdk_no_mgr,
        with_avdmanager=False,
        emulator_script=f"""
            import pathlib, sys
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                print(pathlib.Path({str(avd_list_file)!r}).read_text(encoding="utf-8").strip())
                sys.exit(0)
            sys.exit(1)
        """,
        adb_script="import sys; print('List of devices attached'); sys.exit(0)\n",
        system_images=(),
    )
    incomplete_34 = sdk_no_mgr / "system-images" / "android-34" / "google_apis" / "x86_64"
    incomplete_34.mkdir(parents=True)
    (incomplete_34 / "system.img").write_bytes(b"only-system-img")

    (avd_home / "pixel-incomplete.ini").write_text("target=android-34\n", encoding="utf-8")
    inc_dir = avd_home / "pixel-incomplete.avd"
    inc_dir.mkdir()
    (inc_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\nimage.sysdir.1=system-images/android-34/google_apis/x86_64/\n",
        encoding="utf-8",
    )

    driver_no_mgr = AndroidDriver(paths=paths, sdk_root=sdk_no_mgr, kvm_device=kvm_dev)
    manifest_inc = driver_no_mgr.probe_capabilities()
    assert manifest_inc.status is NodeStatus.DEGRADED
    assert manifest_inc.supported_steps == ()
    assert StepKind.BOOT not in manifest_inc.supported_steps
    assert manifest_inc.supported_runtimes == ()
    assert any("pixel-incomplete" in w for w in manifest_inc.warnings)

    # 2. With an independently creatable image (avdmanager + complete API 35), probe still
    #    excludes pixel-incomplete but advertises READY + BOOT from the creatable image!
    _write_exec_script(
        sdk_no_mgr / "cmdline-tools" / "latest" / "bin" / "avdmanager",
        "import sys\nsys.exit(0)\n",
    )
    _make_complete_system_image(sdk_no_mgr, "android-35", "google_apis", "x86_64")
    manifest_creatable = driver_no_mgr.probe_capabilities()
    assert manifest_creatable.status is NodeStatus.READY
    assert StepKind.BOOT in manifest_creatable.supported_steps
    assert manifest_creatable.supported_runtimes == (
        "android-35",
        "system-images;android-35;google_apis;x86_64",
    )
    assert any("pixel-incomplete" in w for w in manifest_creatable.warnings)

    # 3. Pointer-only AVD (target=android-34, config.ini without image.sysdir): keep target=
    #    as a runtime metadata fallback for disk/ensure checks, but do NOT treat it as proof of
    #    BOOT eligibility when no creatable image exists; independently creatable API 35 still
    #    supplies BOOT.
    sdk_fallback = tmp_path / "sdk-fallback"
    _make_sdk_layout(
        sdk_fallback,
        with_avdmanager=False,
        emulator_script="""
            import sys
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                print("pixel-pointer-only")
                sys.exit(0)
            sys.exit(1)
        """,
        adb_script="import sys; print('List of devices attached'); sys.exit(0)\n",
        system_images=(),
    )
    (avd_home / "pixel-pointer-only.ini").write_text("target=android-34\n", encoding="utf-8")
    ptr_dir = avd_home / "pixel-pointer-only.avd"
    ptr_dir.mkdir()
    (ptr_dir / "config.ini").write_text("hw.device.name=pixel_8\n", encoding="utf-8")

    ptr_meta = android_mod._read_avd_metadata_from_disk(
        "pixel-pointer-only",
        env={"ANDROID_AVD_HOME": str(avd_home)},
        sdk_roots=(sdk_fallback,),
    )
    assert ptr_meta.runtime == "android-34"
    assert ptr_meta.has_verified_boot_files is False
    assert ptr_meta.has_config_sysdir is False

    driver_fallback = AndroidDriver(paths=paths, sdk_root=sdk_fallback, kvm_device=kvm_dev)
    ensure_ptr_34 = driver_fallback.ensure_device(
        DeviceSpec(
            name="pixel-pointer-only",
            platform="android",
            preset="pixel_8",
            runtime="android-34",
        )
    )
    assert ensure_ptr_34.ok is False
    assert ensure_ptr_34.data["conflict"] is True
    assert ensure_ptr_34.data["conflict_field"] == "image.sysdir"
    assert ensure_ptr_34.data["missing_config_sysdir"] is True
    assert "image.sysdir" in ensure_ptr_34.detail

    boot_ptr_only = driver_fallback.boot_device("pixel-pointer-only")
    assert boot_ptr_only.ok is False
    assert boot_ptr_only.data["did_transition"] is False
    assert boot_ptr_only.data["partial_boot"] is False
    assert boot_ptr_only.data["conflict_field"] == "image.sysdir"
    assert boot_ptr_only.data["missing_config_sysdir"] is True
    assert "image.sysdir" in boot_ptr_only.detail

    manifest_ptr_only = driver_fallback.probe_capabilities()
    assert manifest_ptr_only.status is NodeStatus.DEGRADED
    assert manifest_ptr_only.supported_steps == ()
    assert StepKind.BOOT not in manifest_ptr_only.supported_steps
    assert manifest_ptr_only.supported_runtimes == ()
    assert any("pixel-pointer-only" in w for w in manifest_ptr_only.warnings)

    _write_exec_script(
        sdk_fallback / "cmdline-tools" / "latest" / "bin" / "avdmanager",
        "import sys\nsys.exit(0)\n",
    )
    _make_complete_system_image(sdk_fallback, "android-35", "google_apis", "x86_64")
    manifest_ptr_with_creatable = driver_fallback.probe_capabilities()
    assert manifest_ptr_with_creatable.status is NodeStatus.READY
    assert StepKind.BOOT in manifest_ptr_with_creatable.supported_steps
    assert manifest_ptr_with_creatable.supported_runtimes == (
        "android-35",
        "system-images;android-35;google_apis;x86_64",
    )


# ---------------------------------------------------------------------------
# PR #66 Round 9 Review Regression Tests
# ---------------------------------------------------------------------------


def test_root_dependent_earlier_relative_sysdir_retains_verified_sdk_root_for_boot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Retain verified SDK B even when all winning boot files came from absolute entry 2."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()
    avd_home = tmp_path / "avd-home"
    avd_home.mkdir()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))

    launch_env_file = tmp_path / "launch_env.json"
    sdk_a = tmp_path / "sdk-a"
    sdk_b = tmp_path / "sdk-b"
    sdk_b.mkdir(parents=True)

    # Root A (first in root order): tools + relative entry 1 containing ONLY API 35 system.img.
    # Root B (second in root order): NO files for relative entry 1.
    _make_sdk_layout(
        sdk_a,
        with_avdmanager=False,
        emulator_script=f"""
            import json, os, pathlib, sys, time
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                print("pixel-rel-before-abs")
                sys.exit(0)
            tmp_env = pathlib.Path({str(launch_env_file)!r} + f".{{os.getpid()}}.tmp")
            tmp_env.write_text(
                json.dumps({{
                    "android_home": os.environ.get("ANDROID_HOME"),
                    "android_sdk_root": os.environ.get("ANDROID_SDK_ROOT"),
                }}),
                encoding="utf-8",
            )
            os.replace(tmp_env, {str(launch_env_file)!r})
            time.sleep(30.0)
        """,
        adb_script=f"""
            import pathlib, sys
            args = sys.argv[1:]
            booted = pathlib.Path({str(launch_env_file)!r}).exists()
            if args == ["devices", "-l"]:
                print("List of devices attached")
                if booted:
                    print("emulator-5554          device transport_id:1")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                print("pixel-rel-before-abs")
                print("OK")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "shell", "getprop", "sys.boot_completed"]:
                print("1")
                sys.exit(0)
            sys.exit(1)
        """,
        system_images=(),
    )
    a_35 = sdk_a / "system-images" / "android-35" / "google_apis" / "x86_64"
    a_35.mkdir(parents=True)
    (a_35 / "system.img").write_bytes(b"sdk-a-api35-system-only")

    # Entry 2: complete absolute API 34 directory (all winning boot files under SDK B come here).
    abs_34 = tmp_path / "ext" / "system-images" / "android-34" / "google_apis" / "x86_64"
    abs_34.mkdir(parents=True)
    (abs_34 / "system.img").write_bytes(b"abs-api34-system")
    (abs_34 / "ramdisk.img").write_bytes(b"abs-api34-ramdisk")
    (abs_34 / "kernel-ranchu").write_bytes(b"abs-api34-kernel")

    (avd_home / "pixel-rel-before-abs.ini").write_text("target=android-34\n", encoding="utf-8")
    avd_dir = avd_home / "pixel-rel-before-abs.avd"
    avd_dir.mkdir()
    (avd_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\n"
        "image.sysdir.1=system-images/android-35/google_apis/x86_64/\n"
        f"image.sysdir.2={abs_34}/\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("ANDROID_HOME", str(sdk_a))
    monkeypatch.setenv("ANDROID_SDK_ROOT", str(sdk_b))
    driver = AndroidDriver(
        paths=paths,
        kvm_device=kvm_dev,
        boot_timeout=10.0,
        poll_interval=0.05,
    )

    # 1. Even with no sidecar, boot_device() MUST launch under SDK B (where entry 1 is absent)
    #    and MUST NOT fall back to SDK A (which would restore API 35 system.img)!
    boot_no_sidecar = driver.boot_device("pixel-rel-before-abs")
    pid_1 = boot_no_sidecar.data.get("pid")
    try:
        assert boot_no_sidecar.ok is True, boot_no_sidecar.detail
        assert boot_no_sidecar.data["sdk_root"] == str(sdk_b)
        env_1 = json.loads(launch_env_file.read_text(encoding="utf-8"))
        assert env_1["android_home"] == str(sdk_b)
        assert env_1["android_sdk_root"] == str(sdk_b)
    finally:
        if isinstance(pid_1, int):
            with contextlib.suppress(OSError):
                os.killpg(pid_1, signal.SIGKILL)

    # 2. ensure_device() accepts API 34 and persists SDK B into the sidecar.
    launch_env_file.unlink()
    ensure_34 = driver.ensure_device(
        DeviceSpec(
            name="pixel-rel-before-abs",
            platform="android",
            preset="pixel_8",
            runtime="android-34",
        )
    )
    assert ensure_34.ok is True, ensure_34.detail
    assert ensure_34.data["metadata_repaired"] is True
    assert ensure_34.data["sdk_root"] == str(sdk_b)

    # 3. With SDK B removed from discovery, boot_device() still launches under SDK B via sidecar.
    monkeypatch.setenv("ANDROID_SDK_ROOT", str(sdk_a))
    boot_sidecar = driver.boot_device("pixel-rel-before-abs")
    pid_2 = boot_sidecar.data.get("pid")
    try:
        assert boot_sidecar.ok is True, boot_sidecar.detail
        assert boot_sidecar.data["sdk_root"] == str(sdk_b)
        env_2 = json.loads(launch_env_file.read_text(encoding="utf-8"))
        assert env_2["android_home"] == str(sdk_b)
        assert env_2["android_sdk_root"] == str(sdk_b)
    finally:
        if isinstance(pid_2, int):
            with contextlib.suppress(OSError):
                os.killpg(pid_2, signal.SIGKILL)

    # 4. When every configured path is absolute, selected_sdk_root stays omitted (None).
    (avd_dir / "config.ini").write_text(
        f"hw.device.name=pixel_8\nimage.sysdir.1={abs_34}/\n",
        encoding="utf-8",
    )
    meta_abs_only = android_mod._read_avd_metadata_from_disk(
        "pixel-rel-before-abs",
        env={"ANDROID_AVD_HOME": str(avd_home)},
        sdk_roots=(sdk_a, sdk_b),
    )
    assert meta_abs_only.runtime == "android-34"
    assert meta_abs_only.selected_sdk_root is None


# ---------------------------------------------------------------------------
# PR #66 Round 10 Review Regression Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("case_id", "entry1_files", "entry2_api", "entry2_files", "expect_verified"),
    [
        # Conflict cases: kernel-ranchu-64 (filename-first) or missing vendor.img in entry 2
        # overrides/splits entry 1 (API 34) with API 35.
        (
            "kernel_ranchu_64_in_entry2",
            ("system.img", "ramdisk.img", "kernel-ranchu"),
            "android-35",
            ("kernel-ranchu-64",),
            False,
        ),
        (
            "vendor_img_in_entry2",
            ("system.img", "ramdisk.img", "kernel-ranchu"),
            "android-35",
            ("vendor.img",),
            False,
        ),
        # Partition *-qemu.img files live only in the AVD content dir, NOT SDK sysdirs:
        # an API 35 system-qemu.img or vendor-qemu.img in entry 2 MUST NOT disqualify API 34!
        (
            "system_qemu_in_entry2",
            ("system.img", "ramdisk.img", "kernel-ranchu"),
            "android-35",
            ("system-qemu.img",),
            True,
        ),
        (
            "vendor_qemu_in_entry2",
            ("system.img", "ramdisk.img", "kernel-ranchu", "vendor.img"),
            "android-35",
            ("vendor-qemu.img",),
            True,
        ),
        # Inverse controls: entry 1 wins every group OR entry 2 matches the exact same API 34 pkg
        (
            "entry1_has_kernel_ranchu_64",
            ("system.img", "ramdisk.img", "kernel-ranchu-64"),
            "android-35",
            ("kernel-ranchu-64", "kernel-ranchu"),
            True,
        ),
        (
            "entry2_only_lower_priority_kernel_qemu",
            ("system.img", "ramdisk.img", "kernel-ranchu"),
            "android-35",
            ("kernel-qemu",),
            True,
        ),
        (
            "same_package_kernel_ranchu_64_in_entry2",
            ("system.img", "ramdisk.img", "kernel-ranchu"),
            "android-34",
            ("kernel-ranchu-64",),
            True,
        ),
    ],
)
def test_boot_file_filename_precedence_across_search_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    case_id: str,
    entry1_files: tuple[str, ...],
    entry2_api: str,
    entry2_files: tuple[str, ...],
    expect_verified: bool,
) -> None:
    """Match Android Emulator filename-first lookup (e.g. kernel-ranchu-64 before kernel-ranchu)."""
    paths = SimboxPaths(home=tmp_path / f"simbox-{case_id}")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()
    avd_home = tmp_path / f"avd-home-{case_id}"
    avd_home.mkdir()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))

    launch_env_file = tmp_path / f"launch_env_{case_id}.json"
    sdk_a = tmp_path / f"sdk-a-{case_id}"

    _make_sdk_layout(
        sdk_a,
        with_avdmanager=False,
        emulator_script=f"""
            import json, os, pathlib, sys, time
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                print("pixel-kernel-order")
                sys.exit(0)
            tmp_env = pathlib.Path({str(launch_env_file)!r} + f".{{os.getpid()}}.tmp")
            tmp_env.write_text(
                json.dumps({{
                    "android_home": os.environ.get("ANDROID_HOME"),
                    "android_sdk_root": os.environ.get("ANDROID_SDK_ROOT"),
                }}),
                encoding="utf-8",
            )
            os.replace(tmp_env, {str(launch_env_file)!r})
            time.sleep(30.0)
        """,
        adb_script=f"""
            import pathlib, sys
            args = sys.argv[1:]
            booted = pathlib.Path({str(launch_env_file)!r}).exists()
            if args == ["devices", "-l"]:
                print("List of devices attached")
                if booted:
                    print("emulator-5554          device transport_id:1")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                print("pixel-kernel-order")
                print("OK")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "shell", "getprop", "sys.boot_completed"]:
                print("1")
                sys.exit(0)
            sys.exit(1)
        """,
        system_images=(),
    )

    # Entry 1: absolute API 34 directory; Entry 2: relative under sdk_a so both entries are
    # always active in the single evaluated launch root.
    entry1_dir = (
        tmp_path / f"ext-{case_id}" / "system-images" / "android-34" / "google_apis" / "x86_64"
    )
    entry1_dir.mkdir(parents=True)
    for fname in entry1_files:
        (entry1_dir / fname).write_bytes(f"api34-{fname}".encode())

    entry2_dir = sdk_a / "system-images" / entry2_api / "google_apis" / "x86_64"
    entry2_dir.mkdir(parents=True)
    for fname in entry2_files:
        (entry2_dir / fname).write_bytes(f"{entry2_api}-{fname}".encode())

    (avd_home / "pixel-kernel-order.ini").write_text("target=android-34\n", encoding="utf-8")
    avd_dir = avd_home / "pixel-kernel-order.avd"
    avd_dir.mkdir()
    (avd_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\n"
        f"image.sysdir.1={entry1_dir}/\n"
        f"image.sysdir.2=system-images/{entry2_api}/google_apis/x86_64/\n",
        encoding="utf-8",
    )

    driver = AndroidDriver(
        paths=paths,
        sdk_root=sdk_a,
        kvm_device=kvm_dev,
        boot_timeout=10.0,
        poll_interval=0.05,
    )

    manifest = driver.probe_capabilities()
    ensure_34 = driver.ensure_device(
        DeviceSpec(
            name="pixel-kernel-order",
            platform="android",
            preset="pixel_8",
            runtime="android-34",
        )
    )
    ensure_35 = driver.ensure_device(
        DeviceSpec(
            name="pixel-kernel-order",
            platform="android",
            preset="pixel_8",
            runtime="android-35",
        )
    )

    if not expect_verified:
        assert manifest.status is NodeStatus.DEGRADED
        assert manifest.supported_steps == ()
        assert StepKind.BOOT not in manifest.supported_steps
        assert manifest.supported_runtimes == ()
        assert ensure_34.ok is False
        assert ensure_34.data["conflict"] is True
        assert ensure_34.data["actual_runtime"] is None
        assert ensure_35.ok is False
        assert ensure_35.data["conflict"] is True
        assert ensure_35.data["actual_runtime"] is None
    else:
        assert manifest.status is NodeStatus.READY
        assert StepKind.BOOT in manifest.supported_steps
        assert manifest.supported_runtimes == (
            "android-34",
            "system-images;android-34;google_apis;x86_64",
        )
        assert ensure_34.ok is True, ensure_34.detail
        assert ensure_35.ok is False
        assert ensure_35.data["actual_runtime"] == "android-34"
        boot_res = driver.boot_device("pixel-kernel-order")
        pid = boot_res.data.get("pid")
        try:
            assert boot_res.ok is True, boot_res.detail
            expected_root = str(sdk_a)
            assert boot_res.data["sdk_root"] == expected_root
            env_data = json.loads(launch_env_file.read_text(encoding="utf-8"))
            assert env_data["android_home"] == expected_root
        finally:
            if isinstance(pid, int):
                with contextlib.suppress(OSError):
                    os.killpg(pid, signal.SIGKILL)


@pytest.mark.parametrize("has_config_ini_file", [True, False])
def test_pointer_ini_sysdir_does_not_establish_bootability_only_config_ini_qualifies(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    has_config_ini_file: bool,
) -> None:
    """Pointer INI image.sysdir keeps runtime metadata fallback but NEVER proves BOOT support."""
    paths = SimboxPaths(home=tmp_path / f"simbox-{has_config_ini_file}")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()
    avd_home = tmp_path / f"avd-home-{has_config_ini_file}"
    avd_home.mkdir()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))

    launch_env_file = tmp_path / f"launch_env_{has_config_ini_file}.json"
    sdk = tmp_path / f"sdk-{has_config_ini_file}"
    _make_sdk_layout(
        sdk,
        with_avdmanager=False,
        emulator_script=f"""
            import json, os, pathlib, sys, time
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                print("pixel-ptr-sysdir")
                sys.exit(0)
            tmp_env = pathlib.Path({str(launch_env_file)!r} + f".{{os.getpid()}}.tmp")
            tmp_env.write_text(
                json.dumps({{
                    "android_home": os.environ.get("ANDROID_HOME"),
                    "android_sdk_root": os.environ.get("ANDROID_SDK_ROOT"),
                }}),
                encoding="utf-8",
            )
            os.replace(tmp_env, {str(launch_env_file)!r})
            time.sleep(30.0)
        """,
        adb_script=f"""
            import pathlib, sys
            args = sys.argv[1:]
            booted = pathlib.Path({str(launch_env_file)!r}).exists()
            if args == ["devices", "-l"]:
                print("List of devices attached")
                if booted:
                    print("emulator-5554          device transport_id:1")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                print("pixel-ptr-sysdir")
                print("OK")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "shell", "getprop", "sys.boot_completed"]:
                print("1")
                sys.exit(0)
            sys.exit(1)
        """,
        system_images=(("android-35", "google_apis", "x86_64"),),
    )

    # Complete API 35 image is installed on disk, but image.sysdir.1 appears ONLY in pointer INI!
    (avd_home / "pixel-ptr-sysdir.ini").write_text(
        "target=android-35\nimage.sysdir.1=system-images/android-35/google_apis/x86_64/\n",
        encoding="utf-8",
    )
    avd_dir = avd_home / "pixel-ptr-sysdir.avd"
    if has_config_ini_file:
        avd_dir.mkdir()
        (avd_dir / "config.ini").write_text("hw.device.name=pixel_8\n", encoding="utf-8")

    # 1. Pointer INI metadata still identifies API 35, but MUST NOT mark bootable or select root.
    ptr_only_meta = android_mod._read_avd_metadata_from_disk(
        "pixel-ptr-sysdir",
        env={"ANDROID_AVD_HOME": str(avd_home)},
        sdk_roots=(sdk,),
    )
    assert ptr_only_meta.runtime == "android-35"
    assert ptr_only_meta.package_id == "system-images;android-35;google_apis;x86_64"
    assert ptr_only_meta.has_verified_boot_files is False
    assert ptr_only_meta.has_config_sysdir is False
    assert ptr_only_meta.selected_sdk_root is None

    driver = AndroidDriver(
        paths=paths,
        sdk_root=sdk,
        kvm_device=kvm_dev,
        boot_timeout=10.0,
        poll_interval=0.05,
    )

    manifest_ptr = driver.probe_capabilities()
    assert manifest_ptr.status is NodeStatus.DEGRADED
    assert manifest_ptr.supported_steps == ()
    assert StepKind.BOOT not in manifest_ptr.supported_steps
    assert manifest_ptr.supported_runtimes == ()
    assert any("pixel-ptr-sysdir" in w for w in manifest_ptr.warnings)

    preset = "pixel_8" if has_config_ini_file else "default"
    ensure_mismatch = driver.ensure_device(
        DeviceSpec(
            name="pixel-ptr-sysdir",
            platform="android",
            preset=preset,
            runtime="android-34",
        )
    )
    assert ensure_mismatch.ok is False
    assert ensure_mismatch.data["conflict"] is True
    assert ensure_mismatch.data["conflict_field"] == "runtime"
    assert ensure_mismatch.data["actual_runtime"] == "android-35"

    # Consistent with probe_capabilities() and boot_device(): ensure_device() and boot_device()
    # both refuse pointer-only AVDs lacking config.ini image.sysdir entries without spawning.
    ensure_match = driver.ensure_device(
        DeviceSpec(
            name="pixel-ptr-sysdir",
            platform="android",
            preset=preset,
            runtime="android-35",
        )
    )
    assert ensure_match.ok is False
    assert ensure_match.data["conflict"] is True
    assert ensure_match.data["conflict_field"] == "image.sysdir"
    assert ensure_match.data["missing_config_sysdir"] is True
    assert "image.sysdir" in ensure_match.detail
    assert "metadata_repaired" not in ensure_match.data

    boot_ptr = driver.boot_device("pixel-ptr-sysdir")
    assert boot_ptr.ok is False
    assert boot_ptr.data["did_transition"] is False
    assert boot_ptr.data["partial_boot"] is False
    assert boot_ptr.data["conflict_field"] == "image.sysdir"
    assert boot_ptr.data["missing_config_sysdir"] is True
    assert "image.sysdir" in boot_ptr.detail
    assert not launch_env_file.exists()

    # 2. Inverse control: once config.ini itself declares the complete image.sysdir.1,
    #    probe advertises READY + BOOT + API 35, ensure repairs sidecar, and boot launches sdk.
    avd_dir.mkdir(exist_ok=True)
    (avd_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\nimage.sysdir.1=system-images/android-35/google_apis/x86_64/\n",
        encoding="utf-8",
    )

    cfg_meta = android_mod._read_avd_metadata_from_disk(
        "pixel-ptr-sysdir",
        env={"ANDROID_AVD_HOME": str(avd_home)},
        sdk_roots=(sdk,),
    )
    assert cfg_meta.has_verified_boot_files is True
    assert cfg_meta.selected_sdk_root == sdk

    manifest_cfg = driver.probe_capabilities()
    assert manifest_cfg.status is NodeStatus.READY
    assert StepKind.BOOT in manifest_cfg.supported_steps
    assert manifest_cfg.supported_runtimes == (
        "android-35",
        "system-images;android-35;google_apis;x86_64",
    )

    ensure_cfg = driver.ensure_device(
        DeviceSpec(
            name="pixel-ptr-sysdir",
            platform="android",
            preset="pixel_8",
            runtime="android-35",
        )
    )
    assert ensure_cfg.ok is True, ensure_cfg.detail
    assert ensure_cfg.data["metadata_repaired"] is True
    assert ensure_cfg.data["sdk_root"] == str(sdk)

    boot_res = driver.boot_device("pixel-ptr-sysdir")
    pid = boot_res.data.get("pid")
    try:
        assert boot_res.ok is True, boot_res.detail
        assert boot_res.data["sdk_root"] == str(sdk)
        env_data = json.loads(launch_env_file.read_text(encoding="utf-8"))
        assert env_data["android_home"] == str(sdk)
    finally:
        if isinstance(pid, int):
            with contextlib.suppress(OSError):
                os.killpg(pid, signal.SIGKILL)


# ---------------------------------------------------------------------------
# PR #66 Round 11 Review Regression Tests
# ---------------------------------------------------------------------------


def test_stop_device_expected_serials_binding_and_validation(tmp_path: Path) -> None:
    """Bind stop_device() strictly to expected_serials and reject malformed inputs."""
    paths = SimboxPaths(home=tmp_path / "simbox")

    # 1. Defensive validation of expected_serials (even on dry_run=True)
    driver_val = AndroidDriver(paths=paths)
    for bad_expected in (
        "emulator-5554",
        b"emulator-5554",
        {"emulator-5554": True},
        [123],
        [""],
        ["   "],
        ["emulator-5554;id"],
    ):
        with pytest.raises(FabricError):
            driver_val.stop_device(
                "pixel-stop",
                dry_run=True,
                expected_serials=bad_expected,  # type: ignore[arg-type]
            )
    dry_ok = driver_val.stop_device(
        "pixel-stop",
        dry_run=True,
        expected_serials={"EMULATOR-5554"},
    )
    assert dry_ok.ok is True
    assert dry_ok.data["expected_serials"] == ["emulator-5554"]

    # 2. Matching expected_serials stops the bound emulator cleanly (case-insensitive match)
    state_file = tmp_path / "running.flag"
    state_file.write_text("1", encoding="utf-8")

    def _mark_stopped() -> None:
        state_file.unlink(missing_ok=True)

    with _FakeEmulatorConsole(avd_name="pixel-stop", on_kill=_mark_stopped) as console_match:
        sdk_match = tmp_path / "sdk-match"
        _make_sdk_layout(
            sdk_match,
            adb_script=f"""
                import pathlib, sys
                args = sys.argv[1:]
                serial = {console_match.serial!r}
                running = pathlib.Path({str(state_file)!r}).exists()
                if args == ["devices", "-l"]:
                    print("List of devices attached")
                    if running:
                        print(f"{{serial}}          device transport_id:1")
                    sys.exit(0)
                if args == ["-s", serial, "emu", "avd", "name"]:
                    print("pixel-stop\\nOK")
                    sys.exit(0)
                sys.exit(1)
            """,
        )
        driver_match = AndroidDriver(
            paths=paths,
            sdk_root=sdk_match,
            stop_timeout=3.0,
            poll_interval=0.02,
        )
        res_ok = driver_match.stop_device(
            "pixel-stop",
            expected_serials={console_match.serial.upper()},
        )
        assert res_ok.ok is True, res_ok.detail
        assert console_match.killed is True
        assert "kill" in console_match.commands

        # 3a. Empty expected_serials=frozenset() returns already_stopped when absent
        res_empty_absent = driver_match.stop_device("pixel-stop", expected_serials=frozenset())
        assert res_empty_absent.ok is True
        assert res_empty_absent.data["already_stopped"] is True

    # 3b. Empty expected_serials=frozenset() refuses with serial_mismatch if an instance appeared
    # 4. Replacement serial refuses with serial_mismatch and sends ZERO console kill commands
    with _FakeEmulatorConsole(avd_name="pixel-stop") as console_other:
        sdk_other = tmp_path / "sdk-other"
        _make_sdk_layout(
            sdk_other,
            adb_script=f"""
                import sys
                args = sys.argv[1:]
                serial = {console_other.serial!r}
                if args == ["devices", "-l"]:
                    print("List of devices attached")
                    print(f"{{serial}}          device transport_id:2")
                    sys.exit(0)
                if args == ["-s", serial, "emu", "avd", "name"]:
                    print("pixel-stop\\nOK")
                    sys.exit(0)
                sys.exit(1)
            """,
        )
        driver_other = AndroidDriver(
            paths=paths,
            sdk_root=sdk_other,
            stop_timeout=3.0,
            poll_interval=0.02,
        )
        stale_serial = (
            "emulator-5554" if console_other.serial != "emulator-5554" else "emulator-5556"
        )
        res_mismatch = driver_other.stop_device(
            "pixel-stop",
            expected_serials={stale_serial},
        )
        assert res_mismatch.ok is False
        assert res_mismatch.data["action"] == "serial_mismatch"
        assert res_mismatch.data["device_id"] == "pixel-stop"
        assert res_mismatch.data["expected_serials"] == [stale_serial]
        assert res_mismatch.data["unexpected_serials"] == [console_other.serial]
        assert res_mismatch.data["lifecycle_transition"] == "noop"
        assert console_other.killed is False
        assert console_other.commands == []

        res_empty_present = driver_other.stop_device(
            "pixel-stop",
            expected_serials=frozenset(),
        )
        assert res_empty_present.ok is False
        assert res_empty_present.data["action"] == "serial_mismatch"
        assert res_empty_present.data["expected_serials"] == []
        assert res_empty_present.data["unexpected_serials"] == [console_other.serial]
        assert res_empty_present.data["lifecycle_transition"] == "noop"
        assert console_other.killed is False
        assert console_other.commands == []


# ---------------------------------------------------------------------------
# PR #66 Round 12 Review Regression Tests
# ---------------------------------------------------------------------------


def test_unnumbered_image_sysdir_excluded_from_bootability_and_launch_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Only numbered image.sysdir.<N> keys qualify as launch search paths; unnumbered is ignored."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()
    avd_home = tmp_path / "avd-home"
    avd_home.mkdir()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))

    launch_env_file = tmp_path / "launch_env.json"
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        with_avdmanager=False,
        emulator_script=f"""
            import json, os, pathlib, sys, time
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                print("pixel-unnumbered")
                sys.exit(0)
            tmp_env = pathlib.Path({str(launch_env_file)!r} + f".{{os.getpid()}}.tmp")
            tmp_env.write_text(
                json.dumps({{"android_home": os.environ.get("ANDROID_HOME")}}),
                encoding="utf-8",
            )
            os.replace(tmp_env, {str(launch_env_file)!r})
            time.sleep(30.0)
        """,
        adb_script=f"""
            import pathlib, sys
            args = sys.argv[1:]
            booted = pathlib.Path({str(launch_env_file)!r}).exists()
            if args == ["devices", "-l"]:
                print("List of devices attached")
                if booted:
                    print("emulator-5554          device transport_id:1")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                print("pixel-unnumbered\\nOK")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "shell", "getprop", "sys.boot_completed"]:
                print("1")
                sys.exit(0)
            sys.exit(1)
        """,
        system_images=(("android-34", "google_apis", "x86_64"),),
    )

    (avd_home / "pixel-unnumbered.ini").write_text("target=android-34\n", encoding="utf-8")
    avd_dir = avd_home / "pixel-unnumbered.avd"
    avd_dir.mkdir()
    # Complete API 34 image sits behind ONLY unnumbered image.sysdir= (ignored by emulator)
    (avd_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\nimage.sysdir=system-images/android-34/google_apis/x86_64/\n",
        encoding="utf-8",
    )

    meta_unnum = android_mod._read_avd_metadata_from_disk(
        "pixel-unnumbered",
        env={"ANDROID_AVD_HOME": str(avd_home)},
        sdk_roots=(sdk,),
    )
    assert meta_unnum.has_config_sysdir is False
    assert meta_unnum.has_verified_boot_files is False
    assert meta_unnum.selected_sdk_root is None

    driver = AndroidDriver(
        paths=paths,
        sdk_root=sdk,
        kvm_device=kvm_dev,
        boot_timeout=10.0,
        poll_interval=0.05,
    )

    manifest_unnum = driver.probe_capabilities()
    assert manifest_unnum.status is NodeStatus.DEGRADED
    assert manifest_unnum.supported_steps == ()
    assert manifest_unnum.supported_runtimes == ()

    ensure_unnum = driver.ensure_device(
        DeviceSpec(
            name="pixel-unnumbered",
            platform="android",
            preset="pixel_8",
            runtime="android-34",
        )
    )
    assert ensure_unnum.ok is False
    assert ensure_unnum.data["conflict_field"] == "image.sysdir"
    assert ensure_unnum.data["missing_config_sysdir"] is True

    boot_unnum = driver.boot_device("pixel-unnumbered")
    assert boot_unnum.ok is False
    assert boot_unnum.data["did_transition"] is False
    assert boot_unnum.data["conflict_field"] == "image.sysdir"
    assert boot_unnum.data["missing_config_sysdir"] is True
    assert not launch_env_file.exists()

    # Inverse control: numbered image.sysdir.1 qualifies across probe, ensure, and boot
    (avd_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\nimage.sysdir.1=system-images/android-34/google_apis/x86_64/\n",
        encoding="utf-8",
    )
    meta_num = android_mod._read_avd_metadata_from_disk(
        "pixel-unnumbered",
        env={"ANDROID_AVD_HOME": str(avd_home)},
        sdk_roots=(sdk,),
    )
    assert meta_num.has_config_sysdir is True
    assert meta_num.has_verified_boot_files is True
    assert meta_num.selected_sdk_root == sdk

    manifest_num = driver.probe_capabilities()
    assert manifest_num.status is NodeStatus.READY
    assert StepKind.BOOT in manifest_num.supported_steps
    assert manifest_num.supported_runtimes == (
        "android-34",
        "system-images;android-34;google_apis;x86_64",
    )

    ensure_num = driver.ensure_device(
        DeviceSpec(
            name="pixel-unnumbered",
            platform="android",
            preset="pixel_8",
            runtime="android-34",
        )
    )
    assert ensure_num.ok is True, ensure_num.detail
    assert ensure_num.data["sdk_root"] == str(sdk)

    boot_num = driver.boot_device("pixel-unnumbered")
    pid = boot_num.data.get("pid")
    try:
        assert boot_num.ok is True, boot_num.detail
        assert boot_num.data["sdk_root"] == str(sdk)
    finally:
        if isinstance(pid, int):
            with contextlib.suppress(OSError):
                os.killpg(pid, signal.SIGKILL)


def test_empty_configured_image_sysdir_rejected_by_probe_ensure_and_cold_boot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Empty configured image.sysdir.1 must fail probe, ensure, and cold boot; complete succeeds."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()
    avd_home = tmp_path / "avd-home"
    avd_home.mkdir()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))

    launch_env_file = tmp_path / "launch_env.json"
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        with_avdmanager=False,
        emulator_script=f"""
            import json, os, pathlib, sys, time
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                print("pixel-empty-dir")
                sys.exit(0)
            tmp_env = pathlib.Path({str(launch_env_file)!r} + f".{{os.getpid()}}.tmp")
            tmp_env.write_text(
                json.dumps({{"android_home": os.environ.get("ANDROID_HOME")}}),
                encoding="utf-8",
            )
            os.replace(tmp_env, {str(launch_env_file)!r})
            time.sleep(30.0)
        """,
        adb_script=f"""
            import pathlib, sys
            args = sys.argv[1:]
            booted = pathlib.Path({str(launch_env_file)!r}).exists()
            if args == ["devices", "-l"]:
                print("List of devices attached")
                if booted:
                    print("emulator-5554          device transport_id:1")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                print("pixel-empty-dir\\nOK")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "shell", "getprop", "sys.boot_completed"]:
                print("1")
                sys.exit(0)
            sys.exit(1)
        """,
        system_images=(),
    )
    empty_api34 = sdk / "system-images" / "android-34" / "google_apis" / "x86_64"
    empty_api34.mkdir(parents=True)

    (avd_home / "pixel-empty-dir.ini").write_text("target=android-34\n", encoding="utf-8")
    avd_dir = avd_home / "pixel-empty-dir.avd"
    avd_dir.mkdir()
    (avd_dir / "config.ini").write_text(
        "hw.device.name=pixel_8\nimage.sysdir.1=system-images/android-34/google_apis/x86_64/\n",
        encoding="utf-8",
    )

    driver = AndroidDriver(
        paths=paths,
        sdk_root=sdk,
        kvm_device=kvm_dev,
        boot_timeout=10.0,
        poll_interval=0.05,
    )

    # 1. Empty directory -> probe DEGRADED/no BOOT, runtime mismatch preserved, ensure & boot refuse
    manifest_empty = driver.probe_capabilities()
    assert manifest_empty.status is NodeStatus.DEGRADED
    assert manifest_empty.supported_steps == ()
    assert manifest_empty.supported_runtimes == ()

    ensure_mismatch = driver.ensure_device(
        DeviceSpec(
            name="pixel-empty-dir",
            platform="android",
            preset="pixel_8",
            runtime="android-35",
        )
    )
    assert ensure_mismatch.ok is False
    assert ensure_mismatch.data["conflict_field"] == "runtime"
    assert ensure_mismatch.data["actual_runtime"] == "android-34"

    ensure_empty = driver.ensure_device(
        DeviceSpec(
            name="pixel-empty-dir",
            platform="android",
            preset="pixel_8",
            runtime="android-34",
        )
    )
    assert ensure_empty.ok is False
    assert ensure_empty.data["conflict"] is True
    assert ensure_empty.data["conflict_field"] == "boot_files"
    assert ensure_empty.data["missing_config_sysdir"] is False

    boot_empty = driver.boot_device("pixel-empty-dir")
    assert boot_empty.ok is False
    assert boot_empty.data["did_transition"] is False
    assert boot_empty.data["conflict_field"] == "boot_files"
    assert not launch_env_file.exists()

    # 2. Inverse control: populating boot files makes probe, ensure, and boot all succeed
    (empty_api34 / "system.img").write_bytes(b"api34-system")
    (empty_api34 / "ramdisk.img").write_bytes(b"api34-ramdisk")
    (empty_api34 / "kernel-ranchu").write_bytes(b"api34-kernel")

    manifest_ok = driver.probe_capabilities()
    assert manifest_ok.status is NodeStatus.READY
    assert StepKind.BOOT in manifest_ok.supported_steps
    assert manifest_ok.supported_runtimes == (
        "android-34",
        "system-images;android-34;google_apis;x86_64",
    )

    ensure_ok = driver.ensure_device(
        DeviceSpec(
            name="pixel-empty-dir",
            platform="android",
            preset="pixel_8",
            runtime="android-34",
        )
    )
    assert ensure_ok.ok is True, ensure_ok.detail

    boot_ok = driver.boot_device("pixel-empty-dir")
    pid = boot_ok.data.get("pid")
    try:
        assert boot_ok.ok is True, boot_ok.detail
        assert boot_ok.data["did_transition"] is True
    finally:
        if isinstance(pid, int):
            with contextlib.suppress(OSError):
                os.killpg(pid, signal.SIGKILL)


def test_direct_cold_boot_rejects_incompatible_host_abi_and_preserves_attached_and_compatible(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reject incompatible host ABI before cold-boot Popen; keep attached & compatible paths."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    avd_home = tmp_path / "avd-home"
    avd_home.mkdir()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))

    attached_flag = tmp_path / "arm_attached.flag"
    spawned_flag = tmp_path / "emu_spawned.json"

    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        with_avdmanager=False,
        emulator_script=f"""
            import json, os, pathlib, sys, time
            if "-list-avds" in sys.argv:
                print("legacy-arm")
                print("pixel-x86")
                sys.exit(0)
            avd = sys.argv[sys.argv.index("-avd") + 1]
            tmp_f = pathlib.Path({str(spawned_flag)!r} + f".{{os.getpid()}}.tmp")
            tmp_f.write_text(json.dumps({{"avd": avd}}), encoding="utf-8")
            os.replace(tmp_f, {str(spawned_flag)!r})
            time.sleep(30.0)
        """,
        adb_script=f"""
            import json, pathlib, sys
            args = sys.argv[1:]
            attached_arm = pathlib.Path({str(attached_flag)!r}).exists()
            spawned = pathlib.Path({str(spawned_flag)!r}).exists()
            if args == ["devices", "-l"]:
                print("List of devices attached")
                if attached_arm or spawned:
                    print("emulator-5554          device transport_id:1")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                if attached_arm:
                    print("legacy-arm\\nOK")
                else:
                    meta = json.loads(pathlib.Path({str(spawned_flag)!r}).read_text())
                    print(meta["avd"] + "\\nOK")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "shell", "getprop", "sys.boot_completed"]:
                print("1")
                sys.exit(0)
            sys.exit(1)
        """,
        system_images=(
            ("android-35", "google_apis", "arm64-v8a"),
            ("android-35", "google_apis", "x86_64"),
        ),
    )

    for avd_name, abi in (("legacy-arm", "arm64-v8a"), ("pixel-x86", "x86_64")):
        (avd_home / f"{avd_name}.ini").write_text("target=android-35\n", encoding="utf-8")
        d = avd_home / f"{avd_name}.avd"
        d.mkdir()
        (d / "config.ini").write_text(
            f"hw.device.name=pixel_8\nimage.sysdir.1=system-images/android-35/google_apis/{abi}/\n",
            encoding="utf-8",
        )

    driver = AndroidDriver(paths=paths, sdk_root=sdk, boot_timeout=10.0, poll_interval=0.05)

    # 1. Cold boot of stopped arm64-v8a AVD on x86_64 host is refused BEFORE Popen
    cold_arm = driver.boot_device("legacy-arm")
    assert cold_arm.ok is False
    assert cold_arm.data["did_transition"] is False
    assert cold_arm.data["partial_boot"] is False
    assert cold_arm.data["conflict_field"] == "abi"
    assert "arm64-v8a" in cold_arm.detail
    assert not spawned_flag.exists()

    # 2. Already attached AVD still takes the no-spawn already_running path cleanly
    attached_flag.write_text("1", encoding="utf-8")
    live_arm = driver.boot_device("legacy-arm")
    assert live_arm.ok is True, live_arm.detail
    assert live_arm.data["lifecycle_transition"] == "already_running"
    assert live_arm.data["did_transition"] is False
    assert not spawned_flag.exists()
    attached_flag.unlink()

    # 3. Complete compatible x86_64 AVD boots cleanly
    boot_x86 = driver.boot_device("pixel-x86")
    pid = boot_x86.data.get("pid")
    try:
        assert boot_x86.ok is True, boot_x86.detail
        assert boot_x86.data["lifecycle_transition"] == "started"
        assert boot_x86.data["did_transition"] is True
        assert spawned_flag.exists()
    finally:
        if isinstance(pid, int):
            with contextlib.suppress(OSError):
                os.killpg(pid, signal.SIGKILL)


def test_boot_device_operation_scoped_ledgers_isolate_concurrent_exceptions_and_results(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scope transition snapshots per operation on exceptions and results."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    avd_home = tmp_path / "avd-home"
    avd_home.mkdir()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))

    launch_b = tmp_path / "launch_b.json"
    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        emulator_script=f"""
            import json, os, pathlib, sys, time
            if "-list-avds" in sys.argv:
                print("pixel-a")
                print("pixel-b")
                sys.exit(0)
            tmp_f = pathlib.Path({str(launch_b)!r} + f".{{os.getpid()}}.tmp")
            tmp_f.write_text(json.dumps({{"pid": os.getpid()}}), encoding="utf-8")
            os.replace(tmp_f, {str(launch_b)!r})
            time.sleep(30.0)
        """,
        adb_script=f"""
            import pathlib, sys
            args = sys.argv[1:]
            booted = pathlib.Path({str(launch_b)!r}).exists()
            if args == ["devices", "-l"]:
                print("List of devices attached")
                if booted:
                    print("emulator-5554          device transport_id:1")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                print("pixel-b\\nOK")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "shell", "getprop", "sys.boot_completed"]:
                print("1")
                sys.exit(0)
            sys.exit(1)
        """,
        system_images=(("android-35", "google_apis", "x86_64"),),
    )

    for avd_name in ("pixel-a", "pixel-b"):
        (avd_home / f"{avd_name}.ini").write_text("target=android-35\n", encoding="utf-8")
        d = avd_home / f"{avd_name}.avd"
        d.mkdir()
        (d / "config.ini").write_text(
            "hw.device.name=pixel_8\nimage.sysdir.1=system-images/android-35/google_apis/x86_64/\n",
            encoding="utf-8",
        )

    driver = AndroidDriver(paths=paths, sdk_root=sdk, boot_timeout=10.0, poll_interval=0.05)

    # 1. Validation exception before spawn carries operation-scoped snapshot (did_transition=False)
    val_exc: FabricError | None = None
    try:
        driver.boot_device("pixel-a", gpu_mode="bogus-gpu")
    except FabricError as exc:
        val_exc = exc
    assert val_exc is not None
    assert isinstance(getattr(val_exc, "boot_op_id", None), str)
    val_snap = getattr(val_exc, "boot_transition", None)
    assert isinstance(val_snap, dict)
    assert val_snap["device"] == "pixel-a"
    assert val_snap["did_transition"] is False

    # 2. Boot A raises an unexpected pre-spawn RuntimeError
    real_list_avds = driver._list_avds
    fail_once = [True]

    def _boom_for_a(*args: Any, **kwargs: Any) -> list[str]:
        if fail_once[0]:
            fail_once[0] = False
            raise RuntimeError("injected pre-spawn failure for pixel-a")
        return real_list_avds(*args, **kwargs)

    monkeypatch.setattr(driver, "_list_avds", _boom_for_a)
    exc_a: RuntimeError | None = None
    try:
        driver.boot_device("pixel-a")
    except RuntimeError as exc:
        exc_a = exc
    assert exc_a is not None
    op_a = getattr(exc_a, "boot_op_id", None)
    assert isinstance(op_a, str) and op_a
    snap_a = getattr(exc_a, "boot_transition", None)
    assert isinstance(snap_a, dict)
    assert snap_a["device"] == "pixel-a"
    assert snap_a["did_transition"] is False

    # 3. Boot B succeeds on pixel-b and writes did_transition=True into shared last_boot_transition
    res_b = driver.boot_device("pixel-b")
    pid_b = res_b.data.get("pid")
    try:
        assert res_b.ok is True, res_b.detail
        op_b = res_b.data["boot_op_id"]
        assert isinstance(op_b, str) and op_b != op_a
        assert res_b.data["boot_transition"]["device"] == "pixel-b"
        assert res_b.data["boot_transition"]["did_transition"] is True
        assert driver.last_boot_transition is not None
        assert driver.last_boot_transition["device"] == "pixel-b"
        assert driver.last_boot_transition["did_transition"] is True

        # Scoped lookup keeps A and B completely isolated
        rec_a = driver.get_boot_transition(op_a)
        rec_b = driver.get_boot_transition(op_b)
        assert rec_a is not None and rec_a["did_transition"] is False
        assert rec_b is not None and rec_b["did_transition"] is True

        # Reconciliation for Boot A's exceptions MUST NOT borrow Boot B's did_transition=True!
        assert reconcile_boot_ownership(
            driver, boot_res=None, boot_exc=exc_a, created_by_ensure=False
        ) == (False, False, False, False)
        assert reconcile_boot_ownership(
            driver, boot_res=None, boot_exc=val_exc, created_by_ensure=False
        ) == (False, False, False, False)
        # Reconciliation for Boot B claims ownership cleanly
        assert reconcile_boot_ownership(
            driver, boot_res=res_b, boot_exc=None, created_by_ensure=False
        ) == (True, False, False, False)
    finally:
        if isinstance(pid_b, int):
            with contextlib.suppress(OSError):
                os.killpg(pid_b, signal.SIGKILL)


# ---------------------------------------------------------------------------
# PR #66 Round 13 Review & Oversight Regression Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("host_arch", "abi", "expected"),
    [
        ("x86_64", "x86_64", True),
        ("x86_64", "x86", True),
        ("x86_64", "arm64-v8a", False),
        ("x86_64", "arm64", False),
        ("x86_64", "armeabi-v7a", False),
        ("x86_64", "armeabi", False),
        ("amd64", "x86_64", True),
        ("amd64", "arm64-v8a", False),
        ("arm64", "arm64-v8a", True),
        ("arm64", "arm64", True),
        ("arm64", "armeabi-v7a", False),
        ("arm64", "armeabi", False),
        ("arm64", "x86_64", False),
        ("arm64", "x86", False),
        ("aarch64", "arm64-v8a", True),
        ("aarch64", "x86_64", False),
    ],
)
def test_abi_compatibility_helper_matches_emulator_35_3_target_mapping(
    host_arch: str,
    abi: str,
    expected: bool,
) -> None:
    """Emulator 35.3 target mapping rejects cross-family and unsupported ABIs at every API level."""
    assert android_mod._is_abi_compatible_with_host(abi, host_arch) is expected


@pytest.mark.parametrize("api_level", ["android-27", "android-35"])
@pytest.mark.parametrize("bad_abi", ["arm64-v8a", "armeabi-v7a"])
def test_older_and_modern_arm_images_rejected_on_x86_64_before_popen(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    api_level: str,
    bad_abi: str,
) -> None:
    """Reject arm64-v8a/armeabi-v7a on x86_64 at API 27 and 35; preserve attached & x86_64."""
    paths = SimboxPaths(home=tmp_path / "simbox")
    kvm_dev = tmp_path / "kvm"
    kvm_dev.touch()
    avd_home = tmp_path / "avd-home"
    avd_home.mkdir()
    monkeypatch.setenv("ANDROID_AVD_HOME", str(avd_home))

    attached_flag = tmp_path / "arm_attached.flag"
    spawned_flag = tmp_path / "emu_spawned.json"

    sdk = tmp_path / "sdk"
    _make_sdk_layout(
        sdk,
        with_avdmanager=False,
        emulator_script=f"""
            import json, os, pathlib, sys, time
            if "-accel-check" in sys.argv:
                print("accel:\\n0\\nKVM (version 12) is installed and usable.\\naccel")
                sys.exit(0)
            if "-list-avds" in sys.argv:
                print("legacy-arm")
                print("compat-x86")
                sys.exit(0)
            avd = sys.argv[sys.argv.index("-avd") + 1]
            tmp_f = pathlib.Path({str(spawned_flag)!r} + f".{{os.getpid()}}.tmp")
            tmp_f.write_text(json.dumps({{"avd": avd}}), encoding="utf-8")
            os.replace(tmp_f, {str(spawned_flag)!r})
            time.sleep(30.0)
        """,
        adb_script=f"""
            import json, pathlib, sys
            args = sys.argv[1:]
            attached_arm = pathlib.Path({str(attached_flag)!r}).exists()
            spawned = pathlib.Path({str(spawned_flag)!r}).exists()
            if args == ["devices", "-l"]:
                print("List of devices attached")
                if attached_arm or spawned:
                    print("emulator-5554          device transport_id:1")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "emu", "avd", "name"]:
                if attached_arm:
                    print("legacy-arm\\nOK")
                else:
                    meta = json.loads(pathlib.Path({str(spawned_flag)!r}).read_text())
                    print(meta["avd"] + "\\nOK")
                sys.exit(0)
            if args == ["-s", "emulator-5554", "shell", "getprop", "sys.boot_completed"]:
                print("1")
                sys.exit(0)
            sys.exit(1)
        """,
        system_images=((api_level, "google_apis", bad_abi),),
    )

    (avd_home / "legacy-arm.ini").write_text(f"target={api_level}\n", encoding="utf-8")
    arm_dir = avd_home / "legacy-arm.avd"
    arm_dir.mkdir()
    (arm_dir / "config.ini").write_text(
        f"hw.device.name=pixel_8\nimage.sysdir.1=system-images/{api_level}/google_apis/{bad_abi}/\n",
        encoding="utf-8",
    )

    driver = AndroidDriver(
        paths=paths,
        sdk_root=sdk,
        kvm_device=kvm_dev,
        boot_timeout=10.0,
        poll_interval=0.05,
    )

    real_popen = android_mod.subprocess.Popen
    avd_popen_calls: list[list[str]] = []

    def _spy_popen(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        if isinstance(cmd, (list, tuple)) and "-avd" in cmd:
            avd_popen_calls.append(list(cmd))
        return real_popen(cmd, *args, **kwargs)

    monkeypatch.setattr(android_mod.subprocess, "Popen", _spy_popen)

    # 1. Probe must NOT advertise the incompatible ARM image at API 27 or API 35
    manifest_arm_only = driver.probe_capabilities()
    assert manifest_arm_only.status is NodeStatus.DEGRADED
    assert manifest_arm_only.supported_steps == ()
    assert manifest_arm_only.supported_runtimes == ()

    # 2. ensure_device and direct cold boot_device reject before Popen
    ensure_arm = driver.ensure_device(
        DeviceSpec(name="legacy-arm", platform="android", preset="pixel_8", runtime=api_level)
    )
    assert ensure_arm.ok is False
    assert ensure_arm.data["conflict_field"] == "abi"

    cold_arm = driver.boot_device("legacy-arm")
    assert cold_arm.ok is False
    assert cold_arm.data["conflict_field"] == "abi"
    assert cold_arm.data["did_transition"] is False
    assert avd_popen_calls == []
    assert not spawned_flag.exists()

    # 3. Already-attached ARM emulator still takes the no-spawn already_running path
    attached_flag.write_text("1", encoding="utf-8")
    live_arm = driver.boot_device("legacy-arm")
    assert live_arm.ok is True, live_arm.detail
    assert live_arm.data["lifecycle_transition"] == "already_running"
    assert avd_popen_calls == []
    assert not spawned_flag.exists()
    attached_flag.unlink()

    # 4. Inverse control: compatible x86_64 image at the same API level probes and boots cleanly
    _make_complete_system_image(sdk, api_level, "google_apis", "x86_64")
    (avd_home / "compat-x86.ini").write_text(f"target={api_level}\n", encoding="utf-8")
    x86_dir = avd_home / "compat-x86.avd"
    x86_dir.mkdir()
    (x86_dir / "config.ini").write_text(
        f"hw.device.name=pixel_8\nimage.sysdir.1=system-images/{api_level}/google_apis/x86_64/\n",
        encoding="utf-8",
    )

    manifest_ok = driver.probe_capabilities()
    assert manifest_ok.status is NodeStatus.READY
    assert StepKind.BOOT in manifest_ok.supported_steps
    assert f"system-images;{api_level};google_apis;x86_64" in manifest_ok.supported_runtimes
    assert f"system-images;{api_level};google_apis;{bad_abi}" not in manifest_ok.supported_runtimes

    boot_x86 = driver.boot_device("compat-x86")
    pid = boot_x86.data.get("pid")
    try:
        assert boot_x86.ok is True, boot_x86.detail
        assert boot_x86.data["did_transition"] is True
        assert len(avd_popen_calls) == 1
        assert avd_popen_calls[0][avd_popen_calls[0].index("-avd") + 1] == "compat-x86"
        assert spawned_flag.exists()
    finally:
        if isinstance(pid, int):
            with contextlib.suppress(OSError):
                os.killpg(pid, signal.SIGKILL)


def test_boot_device_dry_run_clears_only_own_latest_transition(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Dry-run clears stale state when isolated, and never clobbers real boots in any order."""
    driver = AndroidDriver(paths=SimboxPaths(home=tmp_path / "simbox"))

    # (a) Isolated dry run after a finished real boot / stale state clears last_boot_transition
    driver.last_boot_transition = {"device": "stale", "did_transition": True}
    isolated = driver.boot_device("pixel-dry", dry_run=True)
    assert isolated.ok is True
    assert driver.last_boot_transition is None
    assert driver.get_boot_transition() is None
    isolated_op = isolated.data["boot_op_id"]
    assert isolated_op not in driver._active_boot_transitions
    assert isolated_op not in driver._dry_run_start_state
    isolated_rec = driver.get_boot_transition(isolated_op)
    assert isolated_rec is not None
    assert isolated_rec["device"] == "pixel-dry"
    assert isolated_rec["dry_run"] is True

    # (b) Real boot A starts -> dry run D starts and finishes -> real boot A finishes:
    # dry run MUST NOT overwrite or clear A's latest transition while A owns it!
    op_a = "real-boot-first-op"
    driver._begin_boot_transition(op_a, "pixel-a")
    driver._update_boot_transition(
        op_a,
        prior_state="stopped",
        attempted=True,
        did_transition=True,
    )
    dry_second = driver.boot_device("pixel-dry-second", dry_run=True)
    assert dry_second.ok is True
    dry_second_op = dry_second.data["boot_op_id"]
    assert dry_second_op not in driver._active_boot_transitions
    assert dry_second_op not in driver._dry_run_start_state
    assert driver.get_boot_transition(dry_second_op) is not None

    # A is still the latest owner both before and after A's final update + completion
    mid_latest = driver.last_boot_transition
    assert mid_latest is not None
    assert mid_latest["op_id"] == op_a
    assert mid_latest["device"] == "pixel-a"
    assert driver.get_boot_transition() == mid_latest

    driver._update_boot_transition(op_a, serial="emulator-5554", partial_boot=False)
    finished_a = driver._finish_boot_transition(op_a)
    assert driver.last_boot_transition == finished_a
    assert driver.get_boot_transition() == finished_a
    assert driver.last_boot_transition is not None
    assert driver.last_boot_transition["serial"] == "emulator-5554"

    # (c) Dry run D starts -> real boot B starts (and even finishes) -> dry run D finishes:
    # dry run MUST NOT clear B's latest transition!
    real_finish = driver._finish_boot_transition
    op_b = "real-boot-after-dry-op"
    injected_b = [False]

    def _finish_with_interleaved_real_boot(
        op_id: str,
        *,
        clear_latest_if_isolated_dry_run: bool = False,
    ) -> dict[str, Any]:
        if clear_latest_if_isolated_dry_run and not injected_b[0]:
            injected_b[0] = True
            driver._begin_boot_transition(op_b, "pixel-b")
            driver._update_boot_transition(
                op_b,
                prior_state="stopped",
                attempted=True,
                did_transition=True,
                serial="emulator-5556",
            )
            driver._finish_boot_transition(op_b)
        return real_finish(
            op_id,
            clear_latest_if_isolated_dry_run=clear_latest_if_isolated_dry_run,
        )

    monkeypatch.setattr(driver, "_finish_boot_transition", _finish_with_interleaved_real_boot)
    dry_first = driver.boot_device("pixel-dry-first", dry_run=True)
    assert dry_first.ok is True
    assert injected_b[0] is True

    latest_after_c = driver.last_boot_transition
    assert latest_after_c is not None
    assert latest_after_c["op_id"] == op_b
    assert latest_after_c["device"] == "pixel-b"
    assert latest_after_c["serial"] == "emulator-5556"
    assert latest_after_c["did_transition"] is True
    assert driver.get_boot_transition() == latest_after_c
    assert driver.get_boot_transition(dry_first.data["boot_op_id"]) is not None

    # (d) Real boot C starts -> dry run D starts -> C finishes while D is still active ->
    # D finishes: D MUST NOT clear C's latest record even though active set is empty at D's finish!
    op_c = "real-boot-finishes-during-dry-op"
    driver._begin_boot_transition(op_c, "pixel-c")
    driver._update_boot_transition(
        op_c,
        prior_state="stopped",
        attempted=True,
        did_transition=True,
        serial="emulator-5558",
    )
    finished_c_during_dry = [False]

    def _finish_after_c_completes(
        op_id: str,
        *,
        clear_latest_if_isolated_dry_run: bool = False,
    ) -> dict[str, Any]:
        if clear_latest_if_isolated_dry_run and not finished_c_during_dry[0]:
            finished_c_during_dry[0] = True
            real_finish(op_c)
        return real_finish(
            op_id,
            clear_latest_if_isolated_dry_run=clear_latest_if_isolated_dry_run,
        )

    monkeypatch.setattr(driver, "_finish_boot_transition", _finish_after_c_completes)
    dry_overlap = driver.boot_device("pixel-dry-overlap", dry_run=True)
    assert dry_overlap.ok is True
    assert finished_c_during_dry[0] is True

    latest_after_d = driver.last_boot_transition
    assert latest_after_d is not None
    assert latest_after_d["op_id"] == op_c
    assert latest_after_d["device"] == "pixel-c"
    assert latest_after_d["serial"] == "emulator-5558"
    assert latest_after_d["did_transition"] is True
    assert driver.get_boot_transition() == latest_after_d
    assert driver.get_boot_transition(dry_overlap.data["boot_op_id"]) is not None
    assert not driver._active_boot_transitions
    assert not driver._active_real_boot_ops
    assert not driver._dry_run_start_state


def test_boot_device_popen_failure_clears_attempted_and_avoids_false_ownership(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Confirmed Popen failure leaves attempted=False so created_by_ensure never claims start."""
    driver = AndroidDriver(paths=SimboxPaths(home=tmp_path / "simbox"))
    tools = android_mod._AndroidTools(tmp_path / "adb", tmp_path / "emulator", None, ())
    monkeypatch.setattr(driver, "_discover_tools", lambda: tools)
    monkeypatch.setattr(driver, "_list_avds", lambda *_a, **_kw: ["pixel-vanish"])
    monkeypatch.setattr(driver, "_resolve_boot_launch_context", lambda *_a, **_kw: (None, None))
    monkeypatch.setattr(driver, "_resolve_avd_serial_map", lambda *_a, **_kw: ({}, []))

    def _missing_binary(*_a: Any, **_kw: Any) -> Any:
        raise FileNotFoundError("emulator binary disappeared after discovery")

    monkeypatch.setattr(android_mod.subprocess, "Popen", _missing_binary)
    res = driver.boot_device("pixel-vanish", gpu_mode="host")

    assert res.ok is False
    assert res.data["did_transition"] is False
    assert res.data["partial_boot"] is False
    bt = res.data["boot_transition"]
    assert bt["attempted"] is False
    assert bt["did_transition"] is False
    assert res.data["boot_op_id"] not in driver._active_boot_transitions
    assert reconcile_boot_ownership(
        driver,
        boot_res=res,
        boot_exc=None,
        created_by_ensure=True,
    ) == (False, False, False, False)

    # Inverse control: once Popen returns a child, a post-spawn OSError keeps attempted=True
    class _StuckChild:
        pid = None

        def poll(self) -> None:
            return None

        def terminate(self) -> None:
            pass

        def kill(self) -> None:
            pass

        def wait(self, timeout: float | None = None) -> None:
            raise subprocess.TimeoutExpired("fake child", timeout or 0.0)

    def _fail_post_spawn(*_a: Any, **kw: Any) -> tuple[dict[str, list[Any]], list[Any]]:
        if "deadline" in kw:
            raise OSError("post-spawn I/O failure")
        return {}, []

    monkeypatch.setattr(android_mod.subprocess, "Popen", lambda *_a, **_kw: _StuckChild())
    monkeypatch.setattr(driver, "_resolve_avd_serial_map", _fail_post_spawn)
    post_res = driver.boot_device("pixel-vanish", gpu_mode="host")
    assert post_res.ok is False
    assert post_res.data["boot_transition"]["attempted"] is True
    assert post_res.data["boot_transition"]["did_transition"] is True
    assert post_res.data["boot_transition"]["cleanup_succeeded"] is False
    assert reconcile_boot_ownership(
        driver,
        boot_res=post_res,
        boot_exc=None,
        created_by_ensure=True,
    ) == (True, False, False, False)


@pytest.mark.parametrize("trigger", ["oserror", "keyboard_interrupt"])
@pytest.mark.parametrize("cancel_during_cleanup", [False, True])
@pytest.mark.parametrize("interleave", [False, True])
def test_boot_device_cleanup_cancellation_and_interleaving_retains_scoped_context(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    trigger: str,
    cancel_during_cleanup: bool,
    interleave: bool,
) -> None:
    """Cleanup cancellation never leaks active ops, runs once, and preserves scoped ownership."""
    driver = AndroidDriver(paths=SimboxPaths(home=tmp_path / "simbox"))
    tools = android_mod._AndroidTools(tmp_path / "adb", tmp_path / "emulator", None, ())
    monkeypatch.setattr(driver, "_discover_tools", lambda: tools)
    monkeypatch.setattr(driver, "_list_avds", lambda *_a, **_kw: ["pixel-a"])
    monkeypatch.setattr(driver, "_resolve_boot_launch_context", lambda *_a, **_kw: (None, None))
    state: dict[str, str] = {}

    def _inventory(*_a: Any, **kw: Any) -> tuple[dict[str, list[Any]], list[Any]]:
        if "deadline" in kw:
            record = driver.last_boot_transition
            assert record is not None
            assert record["device"] == "pixel-a" and record["did_transition"] is True
            state["a"] = str(record["op_id"])
            if trigger == "keyboard_interrupt":
                raise KeyboardInterrupt("cancel during boot poll")
            raise OSError("host I/O error after spawn")
        return {}, []

    monkeypatch.setattr(driver, "_resolve_avd_serial_map", _inventory)

    class _PendingChild:
        pid = None
        waits = 0

        def poll(self) -> None:
            return None

        def terminate(self) -> None:
            pass

        def kill(self) -> None:
            pass

        def wait(self, timeout: float | None = None) -> None:
            self.waits += 1
            if self.waits == 1:
                if interleave:
                    with pytest.raises(FabricError):
                        driver.boot_device("pixel-b", gpu_mode="invalid-gpu")
                    latest = driver.last_boot_transition
                    assert latest is not None and latest["device"] == "pixel-b"
                if cancel_during_cleanup:
                    raise KeyboardInterrupt("cancel pending cleanup")
            raise subprocess.TimeoutExpired("fake child", timeout or 0.0)

    child = _PendingChild()
    monkeypatch.setattr(android_mod.subprocess, "Popen", lambda *_a, **_kw: child)
    monkeypatch.setattr(android_mod.os, "killpg", lambda *_: pytest.fail("no real signals"))

    result = None
    err: KeyboardInterrupt | None = None
    try:
        result = driver.boot_device("pixel-a", gpu_mode="host")
    except KeyboardInterrupt as exc:
        err = exc

    expect_exc = trigger == "keyboard_interrupt" or cancel_during_cleanup
    assert (err is not None) is expect_exc
    assert child.waits == 2
    op_a = state["a"]
    assert op_a not in driver._active_boot_transitions
    rec_a = driver.get_boot_transition(op_a)
    assert rec_a is not None
    assert rec_a["did_transition"] is True
    assert rec_a["attempted"] is True
    assert rec_a["cleanup_attempted"] is True
    assert rec_a["cleanup_succeeded"] is False
    assert reconcile_boot_ownership(
        driver,
        boot_res=result,
        boot_exc=err,
        created_by_ensure=False,
    ) == (True, False, False, False)
    if err is not None:
        assert getattr(err, "boot_op_id", None) == op_a
        err_bt = getattr(err, "boot_transition", None)
        assert isinstance(err_bt, dict)
        assert err_bt["device"] == "pixel-a"
        assert err_bt["cleanup_succeeded"] is False


def test_boot_device_true_concurrent_active_boots_isolate_cleanup_and_exceptions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two genuinely simultaneous active boots keep cleanup and exception state isolated."""
    driver = AndroidDriver(
        paths=SimboxPaths(home=tmp_path / "simbox"),
        boot_timeout=10.0,
        poll_interval=0.02,
    )
    tools = android_mod._AndroidTools(tmp_path / "adb", tmp_path / "emulator", None, ())
    monkeypatch.setattr(driver, "_discover_tools", lambda: tools)
    monkeypatch.setattr(driver, "_list_avds", lambda *_a, **_kw: ["pixel-a", "pixel-b"])
    monkeypatch.setattr(driver, "_resolve_boot_launch_context", lambda *_a, **_kw: (None, None))

    a_spawned = threading.Event()
    b_active_with_a = threading.Event()
    release_a = threading.Event()

    class _FakeChild:
        def __init__(self, avd_name: str) -> None:
            self.avd_name = avd_name
            self.pid = None
            self.terminated = False
            self.killed = False
            self._exited = False

        def poll(self) -> int | None:
            return 0 if self._exited else None

        def terminate(self) -> None:
            self.terminated = True
            self._exited = True

        def kill(self) -> None:
            self.killed = True
            self._exited = True

        def wait(self, timeout: float | None = None) -> int:
            _ = timeout
            return 0

    children: dict[str, _FakeChild] = {}
    b_ready = threading.Event()
    active_snapshot_count = [0]

    def _fake_popen(cmd: list[str], **_kw: Any) -> _FakeChild:
        avd_name = cmd[cmd.index("-avd") + 1]
        child = _FakeChild(avd_name)
        children[avd_name] = child
        if avd_name == "pixel-b":
            b_ready.set()
        return child

    def _fake_inventory(*_a: Any, **kw: Any) -> tuple[dict[str, list[Any]], list[Any]]:
        is_poll = "deadline" in kw
        if is_poll:
            if threading.current_thread().name == "boot-a":
                a_spawned.set()
                assert release_a.wait(timeout=5.0), "timed out waiting to resume boot-a"
                raise KeyboardInterrupt("cancel boot-a while boot-b ran")
            with driver._boot_transition_lock:
                active_snapshot_count[0] = len(driver._active_boot_transitions)
            b_active_with_a.set()
            if b_ready.is_set():
                return (
                    {
                        "pixel-b": [
                            android_mod._AdbDevice(
                                serial="emulator-5554",
                                adb_state="device",
                                properties={"transport_id": "1"},
                            )
                        ]
                    },
                    [],
                )
        return {}, []

    monkeypatch.setattr(android_mod.subprocess, "Popen", _fake_popen)
    monkeypatch.setattr(driver, "_resolve_avd_serial_map", _fake_inventory)
    monkeypatch.setattr(driver, "_is_boot_completed", lambda *_a, **_kw: True)
    monkeypatch.setattr(driver, "_query_emulator_avd_name", lambda *_a, **_kw: "pixel-b")
    monkeypatch.setattr(
        driver,
        "_verify_serial_attachment",
        lambda *_a, **_kw: ("matched", "1"),
    )

    exc_a_holder: list[BaseException] = []
    res_b_holder: list[Any] = []

    def _run_a() -> None:
        try:
            driver.boot_device("pixel-a", gpu_mode="host")
        except BaseException as exc:
            exc_a_holder.append(exc)

    def _run_b() -> None:
        res_b_holder.append(driver.boot_device("pixel-b", gpu_mode="host"))

    thread_a = threading.Thread(target=_run_a, name="boot-a")
    thread_b = threading.Thread(target=_run_b, name="boot-b")
    try:
        thread_a.start()
        assert a_spawned.wait(timeout=5.0), "boot-a did not reach post-spawn pause"

        thread_b.start()
        assert b_active_with_a.wait(timeout=5.0), "boot-b did not run while boot-a was active"
        thread_b.join(timeout=5.0)
        assert not thread_b.is_alive()

        release_a.set()
        thread_a.join(timeout=5.0)
        assert not thread_a.is_alive()
    finally:
        release_a.set()
        if thread_a.is_alive():
            thread_a.join(timeout=5.0)
        if thread_b.is_alive():
            thread_b.join(timeout=5.0)

    assert active_snapshot_count[0] == 2
    assert not driver._active_boot_transitions

    assert len(res_b_holder) == 1
    res_b = res_b_holder[0]
    assert res_b.ok is True, res_b.detail
    op_b = res_b.data["boot_op_id"]

    assert len(exc_a_holder) == 1
    exc_a = exc_a_holder[0]
    assert isinstance(exc_a, KeyboardInterrupt)
    op_a = getattr(exc_a, "boot_op_id", None)
    assert isinstance(op_a, str) and op_a != op_b

    # Only pixel-a's child was cleaned up; pixel-b's child was untouched
    assert children["pixel-a"].terminated is True
    assert children["pixel-b"].terminated is False
    assert children["pixel-b"].killed is False

    # Scoped ledgers and reconciliation stay strictly isolated between A and B
    rec_a = driver.get_boot_transition(op_a)
    rec_b = driver.get_boot_transition(op_b)
    assert rec_a is not None
    assert rec_b is not None
    assert rec_a["device"] == "pixel-a"
    assert rec_a["partial_boot"] is True
    assert rec_a["cleanup_attempted"] is True
    assert rec_a["cleanup_succeeded"] is True
    assert rec_b["device"] == "pixel-b"
    assert rec_b["partial_boot"] is False
    assert rec_b["cleanup_attempted"] is False
    assert rec_b["did_transition"] is True
    assert reconcile_boot_ownership(
        driver, boot_res=None, boot_exc=exc_a, created_by_ensure=False
    ) == (False, False, False, False)
    assert reconcile_boot_ownership(
        driver, boot_res=res_b, boot_exc=None, created_by_ensure=False
    ) == (True, False, False, False)


@pytest.mark.parametrize(
    "cleanup_mode",
    ["unreaped", "interrupted", "interrupted_after_reap", "reaped"],
)
def test_boot_device_preexisting_redundant_spawn_cleanup_outcome(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    cleanup_mode: str,
) -> None:
    """Fail cleanly when redundant child stays alive without claiming the pre-existing AVD."""
    driver = AndroidDriver(
        paths=SimboxPaths(home=tmp_path / "simbox"),
        boot_timeout=5.0,
        poll_interval=0.02,
    )
    tools = android_mod._AndroidTools(tmp_path / "adb", tmp_path / "emulator", None, ())
    monkeypatch.setattr(driver, "_discover_tools", lambda: tools)
    monkeypatch.setattr(driver, "_list_avds", lambda *_a, **_kw: ["pixel-pre"])
    monkeypatch.setattr(driver, "_resolve_boot_launch_context", lambda *_a, **_kw: (None, None))

    pre_dev = android_mod._AdbDevice(
        serial="emulator-5554",
        adb_state="device",
        properties={"transport_id": "7"},
    )
    poll_calls = [0]

    def _inventory(*_a: Any, **kw: Any) -> tuple[dict[str, list[Any]], list[Any]]:
        if "deadline" not in kw:
            # Pre-spawn inventory: emulator-5554 is attached but unresolved
            return {}, [pre_dev]
        poll_calls[0] += 1
        # Post-spawn poll: the pre-existing attachment resolves to pixel-pre!
        return {"pixel-pre": [pre_dev]}, []

    monkeypatch.setattr(driver, "_resolve_avd_serial_map", _inventory)
    monkeypatch.setattr(
        driver,
        "_confirm_preexisting_attachments",
        lambda *_a, **_kw: ([pre_dev], False),
    )
    monkeypatch.setattr(driver, "_verify_serial_attachment", lambda *_a, **_kw: ("matched", "7"))
    monkeypatch.setattr(driver, "_query_emulator_avd_name", lambda *_a, **_kw: "pixel-pre")
    monkeypatch.setattr(driver, "_is_boot_completed", lambda *_a, **_kw: True)

    class _RedundantChild:
        pid = 424242

        def poll(self) -> int | None:
            return None

    dup_child = _RedundantChild()
    monkeypatch.setattr(android_mod.subprocess, "Popen", lambda *_a, **_kw: dup_child)

    terminate_calls: list[Any] = []

    def _fake_terminate(proc: Any) -> bool:
        terminate_calls.append(proc)
        if cleanup_mode == "interrupted":
            raise KeyboardInterrupt("interrupted while reaping redundant emulator")
        return cleanup_mode in {"reaped", "interrupted_after_reap"}

    monkeypatch.setattr(android_mod, "_terminate_process_group", _fake_terminate)

    if cleanup_mode == "interrupted_after_reap":

        def _interrupt_on_preexisting_entry(*_a: Any, **_kw: Any) -> Any:
            raise KeyboardInterrupt("interrupted after redundant child reaped")

        monkeypatch.setattr(
            driver,
            "_handle_preexisting_boot_matches",
            _interrupt_on_preexisting_entry,
        )

    if cleanup_mode in {"interrupted", "interrupted_after_reap"}:
        with pytest.raises(KeyboardInterrupt) as exc_info:
            driver.boot_device("pixel-pre", gpu_mode="host")
        exc = exc_info.value
        assert terminate_calls == [dup_child]
        assert not driver._active_boot_transitions
        op_id = getattr(exc, "boot_op_id", None)
        assert isinstance(op_id, str) and op_id
        bt = getattr(exc, "boot_transition", None)
        assert isinstance(bt, dict)
        assert bt["prior_state"] == "running"
        assert bt["did_transition"] is False
        assert bt["cleanup_attempted"] is True
        expect_reaped = cleanup_mode == "interrupted_after_reap"
        assert bt["cleanup_succeeded"] is expect_reaped
        assert bt["redundant_spawn_cleaned"] is expect_reaped
        assert bt["redundant_spawn_pid"] == 424242
        assert bt["serial"] == "emulator-5554"
        assert reconcile_boot_ownership(
            driver, boot_res=None, boot_exc=exc, created_by_ensure=False
        ) == (False, True, False, False)
        return

    res = driver.boot_device("pixel-pre", gpu_mode="host")
    assert terminate_calls == [dup_child]
    assert not driver._active_boot_transitions
    bt = res.data["boot_transition"]

    if cleanup_mode == "unreaped":
        assert res.ok is False
        assert res.data["device_id"] == "pixel-pre"
        assert res.data["serial"] == "emulator-5554"
        assert res.data["preexisting_serial"] == "emulator-5554"
        assert res.data["prior_state"] == "running"
        assert res.data["did_transition"] is False
        assert res.data["partial_boot"] is False
        assert res.data["cleanup_attempted"] is True
        assert res.data["cleanup_succeeded"] is False
        assert res.data["redundant_spawn_cleaned"] is False
        assert res.data["redundant_spawn_pid"] == 424242
        assert "424242" in res.detail
        assert bt["prior_state"] == "running"
        assert bt["did_transition"] is False
        assert bt["partial_boot"] is False
        assert bt["cleanup_attempted"] is True
        assert bt["cleanup_succeeded"] is False
        assert bt["redundant_spawn_cleaned"] is False
        assert bt["redundant_spawn_pid"] == 424242
        assert bt["serial"] == "emulator-5554"
        # Rollback MUST NOT claim ownership of the pre-existing AVD!
        assert reconcile_boot_ownership(
            driver, boot_res=res, boot_exc=None, created_by_ensure=False
        ) == (False, True, False, False)
    else:
        assert res.ok is True, res.detail
        assert res.data["lifecycle_transition"] == "already_running"
        assert res.data["did_transition"] is False
        assert res.data["redundant_spawn_cleaned"] is True
        assert bt["prior_state"] == "running"
        assert bt["did_transition"] is False
        assert bt["cleanup_attempted"] is True
        assert bt["cleanup_succeeded"] is True
        assert bt["redundant_spawn_cleaned"] is True
        assert reconcile_boot_ownership(
            driver, boot_res=res, boot_exc=None, created_by_ensure=False
        ) == (False, True, False, False)
