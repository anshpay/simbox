from __future__ import annotations

import contextlib
import json
import os
import signal
import struct
import subprocess
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from simbox.errors import HostCheckError, IphoneBridgeError
from simbox.fabric import warm_pool_index
from simbox.fabric.warm_pool_freeze import FreezeRecordRefs
from simbox.paths import SimboxPaths
from simbox.turbo import (
    TRANSLATOR_PRESETS,
    NativeTurboClient,
    audit_host_turbo,
    build_turbo_gpu_env,
    clear_app_bundle_cache,
    diff_app_bundle_cache,
    inspect_app_bundle,
    parse_aot_features_list,
    parse_macho_uuids,
    record_app_bundle_cache,
)


def _make_macho64_bytes(slice_uuid: uuid.UUID, extra: bytes = b"code") -> bytes:
    """Build a minimal valid 64-bit little-endian Mach-O header with one LC_UUID command."""
    # mach_header_64: magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved
    lc_uuid = struct.pack("<II", 0x1B, 24) + slice_uuid.bytes
    header = struct.pack(
        "<IIIIIIII",
        0xFEEDFACF,  # MH_MAGIC_64 (little-endian -> bytes CF FA ED FE -> >I = 0xCFFAEDFE)
        0x0100000C,  # CPU_TYPE_ARM64
        0,
        2,  # MH_EXECUTE
        1,  # ncmds
        len(lc_uuid),
        0,
        0,
    )
    return header + lc_uuid + extra


def _make_fat_macho_bytes(uuids: list[uuid.UUID]) -> bytes:
    """Build a minimal valid Universal Fat Mach-O containing multiple 64-bit slices."""
    slices = [_make_macho64_bytes(u, extra=f"slice-{i}".encode()) for i, u in enumerate(uuids)]
    header_len = 8 + 20 * len(slices)
    fat_hdr = bytearray(struct.pack(">II", 0xCAFEBABE, len(slices)))
    offset = header_len
    body = bytearray()
    for sl in slices:
        fat_hdr.extend(struct.pack(">IIIII", 0x0100000C, 0, offset, len(sl), 0))
        body.extend(sl)
        offset += len(sl)
    return bytes(fat_hdr) + bytes(body)


def _make_fake_exe(tmp_path: Path) -> Path:
    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(0o755)
    return exe


def test_parse_macho_uuids_thin_fat_and_non_macho(tmp_path: Path) -> None:
    u1 = uuid.UUID("11111111-2222-3333-4444-555555555555")
    u2 = uuid.UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")

    thin = tmp_path / "AppBin"
    thin.write_bytes(_make_macho64_bytes(u1))
    is_m, found = parse_macho_uuids(thin)
    assert is_m is True
    assert found == (str(u1).upper(),)

    fat = tmp_path / "Universal.dylib"
    fat.write_bytes(_make_fat_macho_bytes([u1, u2]))
    is_fat, found_fat = parse_macho_uuids(fat)
    assert is_fat is True
    assert found_fat == (str(u1).upper(), str(u2).upper())

    txt = tmp_path / "Info.plist"
    txt.write_text("<plist></plist>", encoding="utf-8")
    assert parse_macho_uuids(txt) == (False, ())

    # Symlink is rejected by O_NOFOLLOW.
    link = tmp_path / "LinkBin"
    link.symlink_to(thin)
    assert parse_macho_uuids(link) == (False, ())


def test_inspect_app_bundle_diff_cache_lru_and_smart_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(tmp_path / "simbox-home")
    exe = _make_fake_exe(tmp_path)

    u_main = uuid.UUID("10000000-0000-0000-0000-000000000001")
    u_fw = uuid.UUID("20000000-0000-0000-0000-000000000002")
    u_main_v2 = uuid.UUID("10000000-0000-0000-0000-000000000099")

    app_dir = tmp_path / "DemoApp.app"
    fw_dir = app_dir / "Frameworks" / "Hermes.framework"
    fw_dir.mkdir(parents=True)
    (app_dir / "DemoApp").write_bytes(_make_macho64_bytes(u_main, b"main-v1" * 100))
    (fw_dir / "Hermes").write_bytes(_make_macho64_bytes(u_fw, b"hermes" * 1000))
    (app_dir / "Info.plist").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<plist version="1.0"><dict>'
        "<key>CFBundleIdentifier</key><string>com.example.demo</string>"
        "</dict></plist>\n",
        encoding="utf-8",
    )
    # Symlink escaping bundle must be ignored safely.
    outside = tmp_path / "secret.bin"
    outside.write_bytes(_make_macho64_bytes(u_main_v2))
    (app_dir / "EscapeLink").symlink_to(outside)

    fp1 = inspect_app_bundle(app_dir)
    assert fp1.bundle_name == "DemoApp.app"
    assert fp1.bundle_id == "com.example.demo"
    assert [s.rel_path for s in fp1.slices] == ["DemoApp", "Frameworks/Hermes.framework/Hermes"]
    assert fp1.slices[0].kind == "main"
    assert fp1.slices[1].kind == "framework"
    assert fp1.slices[0].uuids == (str(u_main).upper(),)

    # First diff: everything is added.
    d1 = diff_app_bundle_cache(paths, "iphone18", fp1)
    assert d1.identical is False
    assert len(d1.added_slices) == 2

    install_calls: list[list[str]] = []
    app_installed_state = {"installed": True}

    def fake_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        if "app-state" in cmd:
            out = (
                "installed: yes\nrunning: no\n"
                if app_installed_state["installed"]
                else "not installed\n"
            )
            return subprocess.CompletedProcess(cmd, 0, out, "")
        install_calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, "installed ok\n", "")

    monkeypatch.setattr("simbox.native.models.run_bounded", fake_run)
    client = NativeTurboClient(binary_path=exe, paths=paths)

    r1 = client.install_app_smart("iphone18", app_dir, if_changed=True)
    assert r1["skipped"] is False
    assert r1["installed"] is True
    assert len(install_calls) == 1

    # Re-running install_app_smart with identical bundle AND app still installed skips reinstall!
    r2 = client.install_app_smart("iphone18", app_dir, if_changed=True)
    assert r2["skipped"] is True
    assert r2["reason"] == "bundle_unchanged"
    assert len(install_calls) == 1

    # If the app was removed from the simulator, --if-changed MUST reinstall even if cache matches!
    app_installed_state["installed"] = False
    r3 = client.install_app_smart("iphone18", app_dir, if_changed=True)
    assert r3["skipped"] is False
    assert len(install_calls) == 2
    app_installed_state["installed"] = True

    # Mutate ONLY the small main binary -> Hermes framework remains unchanged (~90% reusable).
    (app_dir / "DemoApp").write_bytes(_make_macho64_bytes(u_main_v2, b"main-v2" * 100))
    fp2 = inspect_app_bundle(app_dir)
    d2 = diff_app_bundle_cache(paths, "iphone18", fp2)
    assert d2.identical is False
    assert d2.unchanged_slices == ("Frameworks/Hermes.framework/Hermes",)
    assert d2.changed_slices == ("DemoApp",)
    assert d2.reuse_ratio > 0.8

    # Record & clear cache per device.
    record_app_bundle_cache(paths, "ipad13", fp2)
    assert clear_app_bundle_cache(paths, device="iphone18") == 1
    assert clear_app_bundle_cache(paths) == 1


def test_freeze_and_thaw_cgroup_v2_and_sigstop_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(tmp_path / "simbox-home")
    exe = _make_fake_exe(tmp_path)
    uid = os.geteuid()

    # Keep synthetic fixture PIDs isolated from the pytest runner's real PID/PPID.
    monkeypatch.setattr("os.getpid", lambda: 1001)
    monkeypatch.setattr("os.getppid", lambda: 1000)

    fake_proc = tmp_path / "proc"
    fake_cg = tmp_path / "cgroup"
    pid_dir = fake_proc / "42424"
    pid_dir.mkdir(parents=True)
    (pid_dir / "status").write_text(f"Name:\tx86sim\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
    # /proc/<pid>/stat: 20 fields after ')'; field index 19 is starttime=98765
    (pid_dir / "stat").write_text("42424 (x86sim) S " + " ".join(["0"] * 18) + " 98765 0 0\n")
    (pid_dir / "cmdline").write_bytes(
        b"/home/user/.local/share/x86sim/var/device-a64-iphone18/simhost\x00"
    )
    cg_leaf = fake_cg / "user.slice" / "x86sim-iphone18.scope"
    cg_leaf.mkdir(parents=True)
    cg_freeze = cg_leaf / "cgroup.freeze"
    cg_freeze.write_text("0\n", encoding="utf-8")
    (cg_leaf / "cgroup.procs").write_text("42424\n", encoding="utf-8")
    (cg_leaf / "cgroup.events").write_text("populated 1\nfrozen 1\n", encoding="utf-8")
    (pid_dir / "cgroup").write_text("0::/user.slice/x86sim-iphone18.scope\n")

    ps_json = json.dumps({"processes": [{"linux_pid": 42424, "name": "SpringBoard"}]})
    monkeypatch.setattr(
        "simbox.native.models.run_bounded",
        lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, ps_json, ""),
    )

    client = NativeTurboClient(binary_path=exe, paths=paths)
    # Explicit exclusive_cgroup=True uses cgroup v2 freeze and waits on cgroup.events frozen=1.
    rec = client.freeze_device(
        "iphone18", proc_root=fake_proc, cgroup_root=fake_cg, exclusive_cgroup=True
    )
    assert rec.method == "cgroup_v2"
    assert rec.cgroup_dev is not None and rec.cgroup_ino is not None
    assert cg_freeze.read_text(encoding="utf-8").strip() == "1"
    assert len(client.list_frozen_devices()) == 1

    # Double-freeze is refused cleanly without overwriting freeze state.
    with pytest.raises(IphoneBridgeError, match="already recorded as frozen"):
        client.freeze_device(
            "iphone18", proc_root=fake_proc, cgroup_root=fake_cg, exclusive_cgroup=True
        )

    wake = client.thaw_device("iphone18", proc_root=fake_proc, cgroup_root=fake_cg)
    assert wake["method"] == "cgroup_v2"
    assert wake["cgroup_unfrozen"] is True
    assert wake["recorded_pids"] == 1
    assert wake["resumed_processes"] is None
    assert cg_freeze.read_text(encoding="utf-8").strip() == "0"
    assert client.list_frozen_devices() == []

    # Without exclusive_cgroup=True (default), MUST NOT trust a cgroup scan — uses pidfd SIGSTOP!
    fd_to_pid: dict[int, int] = {}
    next_fd = [9000]
    signals_sent: list[tuple[int, int]] = []
    closed_fds: list[int] = []
    real_close = os.close

    def fake_pidfd_open(pid: int, _flags: int = 0) -> int:
        fd = next_fd[0]
        next_fd[0] += 1
        fd_to_pid[fd] = pid
        fdinfo_dir = fake_proc / "self" / "fdinfo"
        fdinfo_dir.mkdir(parents=True, exist_ok=True)
        (fdinfo_dir / str(fd)).write_text(f"Pid:\t{pid}\n", encoding="utf-8")
        return fd

    def fake_pidfd_send_signal(fd: int, sig: int) -> None:
        signals_sent.append((fd_to_pid[fd], int(sig)))

    def fake_close(fd: int) -> None:
        if fd in fd_to_pid:
            closed_fds.append(fd)
            return
        real_close(fd)

    monkeypatch.setattr("os.pidfd_open", fake_pidfd_open, raising=False)
    monkeypatch.setattr("signal.pidfd_send_signal", fake_pidfd_send_signal, raising=False)
    monkeypatch.setattr("os.close", fake_close)

    rec_sig = client.freeze_device("iphone18", proc_root=fake_proc, cgroup_root=fake_cg)
    assert rec_sig.method == "sigstop"
    assert cg_freeze.read_text(encoding="utf-8").strip() == "0"
    assert signals_sent == [(42424, int(signal.SIGSTOP))]

    # If PID starttime changed (PID recycled), thaw must NOT signal the unrelated process!
    (pid_dir / "stat").write_text("42424 (other) S " + " ".join(["0"] * 18) + " 11111 0 0\n")
    signals_sent.clear()
    wake_recycled = client.thaw_device("iphone18", proc_root=fake_proc, cgroup_root=fake_cg)
    assert wake_recycled["resumed_processes"] == 0
    assert signals_sent == []


def test_audit_host_turbo_multi_vendor_amd_intel_nvidia_arm64(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(tmp_path / "simbox-home")
    fake_sys = tmp_path / "sys"
    ksm_dir = fake_sys / "ksm"
    ksm_dir.mkdir(parents=True)
    (ksm_dir / "run").write_text("1\n")
    (ksm_dir / "pages_sharing").write_text("65536\n")
    thp = fake_sys / "thp"
    thp.write_text("always [madvise] never\n")
    avic = fake_sys / "avic"
    avic.write_text("1\n")
    apicv = fake_sys / "apicv"
    apicv.write_text("Y\n")
    uring = fake_sys / "io_uring_disabled"
    uring.write_text("0\n")
    swaps = fake_sys / "swaps"
    swaps.write_text("Filename\tType\tSize\n/dev/zram0\tpartition\t8388604\n")
    mounts = fake_sys / "mounts"
    mounts.write_text("/dev/nvme0n1p2 / btrfs rw 0 0\n")
    cpuinfo = fake_sys / "cpuinfo"

    monkeypatch.setattr("simbox.turbo.host_tune._SYS_KSM_DIR", ksm_dir)
    monkeypatch.setattr("simbox.turbo.host_tune._SYS_THP_ENABLED", thp)
    monkeypatch.setattr("simbox.turbo.host_tune._SYS_KVM_AMD_AVIC", avic)
    monkeypatch.setattr("simbox.turbo.host_tune._SYS_KVM_INTEL_APICV", apicv)
    monkeypatch.setattr("simbox.turbo.host_tune._PROC_IO_URING_DISABLED", uring)
    monkeypatch.setattr("simbox.turbo.host_tune._PROC_SWAPS", swaps)
    monkeypatch.setattr("simbox.turbo.host_tune._PROC_MOUNTS", mounts)
    monkeypatch.setattr("simbox.turbo.host_tune._PROC_CPUINFO", cpuinfo)
    monkeypatch.setattr("simbox.turbo.host_tune.has_usable_udmabuf", lambda: True)

    # 1. AMD CPU + AMD RADV GPU + apply_userspace=True -> 100% score & env.sh created.
    cpuinfo.write_text("vendor_id\t: AuthenticAMD\n")
    monkeypatch.setattr("platform.machine", lambda: "x86_64")
    rep_amd = audit_host_turbo(
        paths,
        gpus=({"vendor_id": "0x1002", "device_name": "AMD Radeon", "driver_name": "radv"},),
        apply_userspace=True,
    )
    assert rep_amd.cpu_vendor == "amd"
    assert rep_amd.gpu_vendor == "amd"
    assert rep_amd.score_pct == 100
    assert (paths.shader_cache_dir / "env.sh").is_file()
    assert "MESA_SHADER_CACHE_DIR" in rep_amd.shader_cache_env

    # 2. Intel CPU + NVIDIA GPU (udmabuf False still optimal for NVIDIA!).
    cpuinfo.write_text("vendor_id\t: GenuineIntel\n")
    monkeypatch.setattr("simbox.turbo.host_tune.has_usable_udmabuf", lambda: False)
    nv_paths = SimboxPaths(tmp_path / "nv-home")
    rep_nv = audit_host_turbo(
        nv_paths,
        gpus=({"vendor_id": "0x10de", "device_name": "NVIDIA RTX 4090", "driver_name": "NVIDIA"},),
        apply_userspace=True,
    )
    assert rep_nv.cpu_vendor == "intel"
    assert rep_nv.gpu_vendor == "nvidia"
    assert rep_nv.score_pct == 100
    assert "__GL_SHADER_DISK_CACHE_PATH" in build_turbo_gpu_env(nv_paths, "nvidia")

    # 3. ARM64 Linux host reports native ARM64 KVM item cleanly (with stubbed /dev/kvm & page size).
    cpuinfo.write_text("Features\t: fp asimd\n")
    fake_kvm = fake_sys / "dev_kvm"
    fake_kvm.write_text("", encoding="utf-8")
    monkeypatch.setattr("simbox.turbo.host_tune._DEV_KVM", fake_kvm)
    monkeypatch.setattr("os.access", lambda _p, _m: True)
    monkeypatch.setattr("os.sysconf", lambda _k: 16384)
    monkeypatch.setattr("platform.machine", lambda: "aarch64")
    rep_arm = audit_host_turbo(paths, gpus=(), apply_userspace=False)
    assert rep_arm.cpu_vendor == "arm64"
    assert any(it.key == "kvm_irq_accel" and "ARM64" in it.title for it in rep_arm.items)


def test_parse_aot_features_list_and_turbo_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample = (
        "device /var/device-a64 (preset: full); changes apply at the next boot\n"
        "  [ ] wallpaper  ~ 207 MB (every boot)  Wallpaper\n"
        "  [x] xctest     ~ 440 MB (when used)   UI testing\n"
    )
    preset, items = parse_aot_features_list(sample)
    assert preset == "full"
    assert len(items) == 2
    assert items[0].name == "wallpaper" and items[0].enabled is False and items[0].approx_mb == 207
    assert items[1].name == "xctest" and items[1].enabled is True and items[1].approx_mb == 440

    exe = _make_fake_exe(tmp_path)
    client = NativeTurboClient(binary_path=exe, paths=SimboxPaths(tmp_path / "home"))

    # Strict input validation checks across all turbo methods.
    with pytest.raises(HostCheckError, match="Unsupported host limit key"):
        client.limits_set({"BAD_KEY": "1"})
    with pytest.raises(HostCheckError, match="Invalid translator setting key"):
        client.translator_set("iphone18", {"PATH": "/tmp"})
    with pytest.raises(HostCheckError, match="Unknown translator preset"):
        client.translator_apply_preset("iphone18", "turbo_invalid")
    with pytest.raises(HostCheckError, match="Specify at most one tunnel"):
        client.serve_start(tailscale=True, cloudflared=True)
    with pytest.raises(HostCheckError, match="Invalid privacy service"):
        client.apply_env("iphone18", grants=["root=com.example.app"])
    with pytest.raises(HostCheckError, match="Specify at least one test source"):
        client.run_xctest("iphone18")
    with pytest.raises(IphoneBridgeError, match="Invalid"):
        client.tap("iphone18", "--evil-flag")
    assert "performance" in TRANSLATOR_PRESETS

    # Verify translator preset dispatches expected X86SIM_A64_* knobs.
    seen: list[list[str]] = []
    monkeypatch.setattr(
        "simbox.native.models.run_bounded",
        lambda cmd, **_kw: (
            seen.append(list(cmd)),
            subprocess.CompletedProcess(cmd, 0, "ok\n", ""),
        )[1],
    )
    res = client.translator_apply_preset("iphone18", "performance")
    assert res["preset"] == "performance"
    assert "X86SIM_A64_SIDE_EXITS=2" in seen[-1]
    assert "X86SIM_A64_SKIP_RET=1" in seen[-1]


def test_cli_host_turbo_and_dev_full_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from simbox.cli import main

    # 1. simbox host tune --json (stubbed audit_host_turbo so CLI reads zero host /proc or /sys)
    from simbox.doctor import CheckResult, Severity
    from simbox.turbo import HostTuneItem, HostTurboReport

    seen_audit_kwargs: list[dict[str, Any]] = []

    def fake_audit_host_turbo(_paths: SimboxPaths, **kw: Any) -> HostTurboReport:
        seen_audit_kwargs.append(dict(kw))
        return HostTurboReport(
            arch="x86_64",
            cpu_vendor="amd",
            gpu_vendor="unknown",
            score=10,
            max_score=20,
            items=(
                HostTuneItem(
                    key="gpu_zero_copy",
                    title="GPU Rendering Mode (Vulkan Probe Unavailable)",
                    status="tunable",
                    summary="vulkaninfo missing",
                    impact="unknown",
                    weight=10,
                ),
            ),
            shader_cache_env={},
            applied_actions=(),
        )

    monkeypatch.setattr(
        "simbox.doctor._check_vulkan",
        lambda: (CheckResult("vulkan", Severity.FAIL, "vulkaninfo missing"), ()),
    )
    monkeypatch.setattr("simbox.cli.audit_host_turbo", fake_audit_host_turbo)
    assert main(["host", "tune", "--apply", "--json"]) == 0
    host_out = json.loads(capsys.readouterr().out)
    assert host_out["ok"] is True
    assert host_out["gpu_vendor"] == "unknown"
    assert seen_audit_kwargs[-1]["vulkan_probe_ok"] is False
    assert seen_audit_kwargs[-1]["apply_userspace"] is True

    # 2. Stub NativeTurboClient and verify every CLI subcommand under `turbo` and `dev`.
    class StubTurbo:
        def __init__(self, **_kw: Any) -> None:
            pass

        def pool_status(self, **_kw: Any) -> dict[str, Any]:
            return {"pool": "pool", "free": 2, "ok": False}

        def pool_up(self, count: int, **_kw: Any) -> dict[str, Any]:
            return {"count": count}

        def pool_take(self, **_kw: Any) -> dict[str, Any]:
            return {"device": "pool-1"}

        def pool_release(self, device: str, **_kw: Any) -> dict[str, Any]:
            return {"device": device}

        def pool_renew(self, device: str, **_kw: Any) -> dict[str, Any]:
            return {"device": device}

        def pool_down(self, **_kw: Any) -> dict[str, Any]:
            return {"stopped": 2}

        def pool_ksm(self, _mode: Any = None) -> dict[str, Any]:
            return {"running": True}

        def freeze_device(self, device: str, *, pin_inventory_uuid: bool) -> Any:
            assert pin_inventory_uuid
            from simbox.turbo import FrozenDeviceRecord

            return FrozenDeviceRecord(
                device, "cgroup_v2", "2026-12-10T00:00:00Z", "/cg", ((10, 1),)
            )

        def thaw_device(self, device: str) -> dict[str, Any]:
            return {"device": device, "method": "cgroup_v2", "resumed_processes": 1, "wake_ms": 4.2}

        def list_frozen_devices(self) -> list[Any]:
            return []

        def saved_list(self, **_kw: Any) -> dict[str, Any]:
            return {"saved": []}

        def saved_save(self, *_a: Any, **_kw: Any) -> str:
            return "saved"

        def saved_restore(self, *_a: Any, **_kw: Any) -> str:
            return "restored"

        def saved_delete(self, *_a: Any, **_kw: Any) -> str:
            return "deleted"

        def limits_status(self) -> dict[str, Any]:
            return {"can_boot": True}

        def limits_set(self, _kv: Any) -> dict[str, Any]:
            return {"can_boot": True}

        def limits_device(self, *_a: Any, **_kw: Any) -> str:
            return "updated"

        def snapshot(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"elements": []}

        def tap(self, *_a: Any, **_kw: Any) -> str:
            return "tapped"

        def type_text(self, *_a: Any, **_kw: Any) -> str:
            return "typed"

        def wait_for(self, *_a: Any, **_kw: Any) -> str:
            return "found"

        def expect(self, *_a: Any, **_kw: Any) -> tuple[bool, str]:
            return True, "PASS"

        def ax_audit(self, *_a: Any, **_kw: Any) -> tuple[bool, dict[str, Any]]:
            return True, {"issues": []}

        def ps(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"processes": []}

        def logs(self, *_a: Any, **_kw: Any) -> str:
            return "log line"

        def fidelity(self, *_a: Any, **_kw: Any) -> str:
            return "high"

        def compare_screen(self, *_a: Any, **_kw: Any) -> tuple[bool, dict[str, Any]]:
            return True, {"diff_pixels": 0}

        def record_start(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"recording": True}

        def record_stop(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"recording": False}

        def record_status(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"recording": False}

        def serve_start(self, **_kw: Any) -> str:
            return "http://127.0.0.1:8080"

        def serve_status(self) -> str:
            return "running"

        def serve_stop(self) -> str:
            return "stopped"

        def serve_link(self, **_kw: Any) -> str:
            return "http://127.0.0.1:8080/?t=abc"

        def translator_show(self, _d: str) -> str:
            return "X86SIM_A64_SIDE_EXITS=2"

        def translator_apply_preset(self, d: str, preset: str) -> dict[str, Any]:
            return {"device": d, "preset": preset, "settings": {"X86SIM_A64_SIDE_EXITS": "2"}}

        def translator_set(self, *_a: Any, **_kw: Any) -> str:
            return "set"

        def translator_clear(self, *_a: Any, **_kw: Any) -> str:
            return "cleared"

        def aot_config(self) -> dict[str, Any]:
            return {"scope": "hot"}

        def aot_features_list(self, d: str) -> dict[str, Any]:
            return {"device": d, "preset": "full", "features": []}

        def aot_features_preset(self, *_a: Any) -> str:
            return "lean"

        def aot_features_set(self, *_a: Any) -> str:
            return "off"

        def profile_app(self, *_a: Any, **_kw: Any) -> str:
            return "top symbols"

        def install_app_smart(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"skipped": True, "reason": "bundle_unchanged"}

        def net_capture(self, *_a: Any, **_kw: Any) -> str:
            return "capture on"

        def net_log(self, *_a: Any, **_kw: Any) -> str:
            return "GET /api 200"

        def net_mock_add(self, *_a: Any, **_kw: Any) -> str:
            return "mock 1"

        def net_mock_list(self, *_a: Any) -> str:
            return "1: https://example.com"

        def net_mock_clear(self, *_a: Any) -> str:
            return "cleared"

        def apply_env(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"applied": True}

        def dev_status(self) -> dict[str, Any]:
            return {"schema": 2, "ready_sim": True}

        def dev_setup(self, *_a: Any, **_kw: Any) -> str:
            return "setup ok"

        def dev_new(self, *_a: Any, **_kw: Any) -> str:
            return "created"

        def dev_build(self, *_a: Any, **_kw: Any) -> str:
            return "/tmp/Demo.app"

        def dev_run(self, *_a: Any, **_kw: Any) -> str:
            return "running"

        def dev_test(self, *_a: Any, **_kw: Any) -> tuple[bool, str]:
            return True, "tests passed"

        def run_xctest(self, *_a: Any, **_kw: Any) -> tuple[bool, str]:
            return True, "xctest passed"

        def dev_convert(self, *_a: Any, **_kw: Any) -> str:
            return "converted"

        def dev_metro(self, *_a: Any, **_kw: Any) -> str:
            return "metro started"

        def dev_reload(self) -> str:
            return "reloaded"

        def dev_ship(self, *_a: Any, **_kw: Any) -> str:
            return "shipped"

    monkeypatch.setattr("simbox.cli.NativeTurboClient", StubTurbo)
    for argv in (
        ["turbo", "pool", "status", "--json"],
        ["turbo", "pool", "up", "2", "--model", "iPhone 18 Pro", "--preset", "lean", "--json"],
        ["turbo", "pool", "take", "--ttl", "600", "--json"],
        ["turbo", "pool", "release", "pool-1", "--json"],
        ["turbo", "pool", "renew", "pool-1", "--ttl", "900", "--json"],
        ["turbo", "pool", "down", "--delete", "--json"],
        ["turbo", "pool", "ksm", "idle", "--json"],
        ["turbo", "freeze", "iphone18", "--json"],
        ["turbo", "thaw", "iphone18", "--json"],
        ["turbo", "frozen", "--json"],
        ["turbo", "saved", "list", "--sizes", "--json"],
        ["turbo", "saved", "save", "iphone18", "clean", "--json"],
        ["turbo", "saved", "restore", "clean", "iphone18-copy", "--json"],
        ["turbo", "saved", "delete", "clean", "--json"],
        ["turbo", "limits", "status", "--json"],
        ["turbo", "limits", "set", "X86SIM_MAX_DEVICES=4", "--json"],
        ["turbo", "limits", "device", "iphone18", "--mem-max", "4G", "--json"],
        ["turbo", "snapshot", "iphone18", "--compact", "--json"],
        ["turbo", "tap", "iphone18", "@e3", "--json"],
        ["turbo", "type", "iphone18", "hello", "--submit", "--json"],
        ["turbo", "wait-for", "iphone18", "button:Continue", "--json"],
        ["turbo", "expect", "iphone18", "button:Continue", "--json"],
        ["turbo", "ax-audit", "iphone18", "--all", "--json"],
        ["turbo", "ps", "iphone18", "--sort", "rss", "--json"],
        ["turbo", "logs", "iphone18", "com.example.app", "--lines", "50", "--json"],
        ["turbo", "fidelity", "iphone18", "high", "--json"],
        ["turbo", "compare", "iphone18", "--baseline", "/tmp/base.png", "--json"],
        ["turbo", "record", "start", "iphone18", "--out", "/tmp/v.mp4", "--json"],
        ["turbo", "record", "status", "iphone18", "--json"],
        ["turbo", "record", "stop", "iphone18", "--json"],
        ["turbo", "serve", "start", "--listen", "127.0.0.1:8080", "--json"],
        ["turbo", "serve", "status", "--json"],
        ["turbo", "serve", "link", "--device", "iphone18", "--control", "--json"],
        ["turbo", "serve", "stop", "--json"],
        ["turbo", "translator", "show", "iphone18", "--json"],
        ["turbo", "translator", "preset", "iphone18", "performance", "--json"],
        ["turbo", "translator", "set", "iphone18", "X86SIM_A64_SIDE_EXITS=2", "--json"],
        ["turbo", "translator", "clear", "iphone18", "--json"],
        ["turbo", "aot-config", "--json"],
        ["turbo", "aot-features", "list", "iphone18", "--json"],
        ["turbo", "aot-features", "preset", "iphone18", "lean", "--json"],
        ["turbo", "aot-features", "set", "iphone18", "widgets", "off", "--json"],
        ["turbo", "profile", "iphone18", "com.example.app", "--secs", "5", "--json"],
        ["turbo", "app-cache", "install", "iphone18", "/tmp/Demo.app", "--if-changed", "--json"],
        ["turbo", "app-cache", "clear", "--json"],
        ["turbo", "net", "capture", "iphone18", "com.example.app", "on", "--json"],
        ["turbo", "net", "log", "iphone18", "--json"],
        [
            "turbo",
            "net",
            "mock-add",
            "iphone18",
            "https://api.example.com/v1",
            "--status",
            "200",
            "--json",
        ],
        ["turbo", "net", "mock-list", "iphone18", "--json"],
        ["turbo", "net", "mock-clear", "iphone18", "--json"],
        ["turbo", "env", "iphone18", "--appearance", "dark", "--locale", "en_US", "--json"],
        ["dev", "status", "--json"],
        ["dev", "setup", "swift", "--json"],
        ["dev", "new", "MyApp", "--json"],
        ["dev", "build", "/tmp/MyApp", "--device", "iphone18", "--json"],
        ["dev", "run", "/tmp/MyApp", "--device", "iphone18", "--start", "--json"],
        ["dev", "test", "/tmp/MyApp", "--device", "iphone18", "--xctest", "--json"],
        ["dev", "xctest", "iphone18", "--spm", "/tmp/MyApp", "--json"],
        ["dev", "convert", "/tmp/App.xcodeproj", "--json"],
        ["dev", "metro", "/tmp/MyApp", "--json"],
        ["dev", "reload", "--json"],
        ["dev", "ship", "/tmp/MyApp", "--simulator", "--json"],
    ):
        assert main(argv) == 0, f"CLI failed for {argv}"
        parsed = json.loads(capsys.readouterr().out)
        if isinstance(parsed, dict):
            assert parsed.get("ok") is True, f"Expected ok=True for {argv}, got {parsed}"


def test_adversarial_security_and_correctness_regressions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from simbox.cli import main
    from simbox.errors import SubprocessError
    from simbox.turbo import apply_host_shader_cache
    from simbox.turbo.host_tune import _detect_reflink_fstype
    from simbox.x86sim import NativeSimulatorClient

    paths = SimboxPaths(tmp_path / "simbox-home")
    exe = _make_fake_exe(tmp_path)
    client = NativeTurboClient(binary_path=exe, paths=paths)

    # P0 #1: Tampered freeze state pointing at arbitrary file MUST be refused on thaw!
    victim = tmp_path / "important.conf"
    victim.write_text("KEEP_ME\n", encoding="utf-8")
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True)
    (paths.native_freeze_dir / "iphone18.json").write_text(
        json.dumps(
            {
                "device": "iphone18",
                "method": "cgroup_v2",
                "frozen_at": "2026-12-10T00:00:00Z",
                "cgroup_freeze_file": str(victim),
                "pids": [{"pid": 1234, "starttime": 99}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(IphoneBridgeError):
        client.thaw_device("iphone18", cgroup_root=tmp_path / "cg")
    assert victim.read_text(encoding="utf-8") == "KEEP_ME\n"
    (paths.native_freeze_dir / "iphone18.json").unlink()

    # P0 #1: Symlinked cgroup dir & foreign PID in cgroup.procs refuse cgroup freeze.
    monkeypatch.setattr("os.getpid", lambda: 1001)
    monkeypatch.setattr("os.getppid", lambda: 1000)
    uid = os.geteuid()
    fake_proc = tmp_path / "proc2"
    fake_cg = tmp_path / "cg2"
    user_slice = fake_cg / "user.slice"
    user_slice.mkdir(parents=True)
    (user_slice / "cgroup.freeze").write_text("0\n", encoding="utf-8")
    (user_slice / "x86sim-pool-1.scope").symlink_to(user_slice)

    # P0 #2: pool-1 MUST NOT match pool-10, and vim editing device-a64-pool-1 MUST NOT match!
    for pid, cmdline_bytes in (
        (50001, b"/opt/x86sim/simhost /var/device-a64-pool-1/data\x00"),
        (50002, b"/opt/x86sim/simhost /var/device-a64-pool-10/data\x00"),
        (50003, b"/usr/bin/vim\x00/var/device-a64-pool-1/data/app.log\x00"),
    ):
        pdir = fake_proc / str(pid)
        pdir.mkdir(parents=True)
        (pdir / "status").write_text(f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
        (pdir / "stat").write_text(f"{pid} (proc) S " + " ".join(["0"] * 18) + " 555 0 0\n")
        (pdir / "cmdline").write_bytes(cmdline_bytes)
        (pdir / "cgroup").write_text("0::/user.slice/x86sim-pool-1.scope\n")

    monkeypatch.setattr(
        "simbox.native.models.run_bounded",
        lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, '{"processes":[]}', ""),
    )
    killed: list[tuple[int, int]] = []
    fake_fds: dict[int, int] = {}
    fd_seq = [9500]
    real_close2 = os.close

    def _fake_open2(pid: int, _flags: int = 0) -> int:
        fd = fd_seq[0]
        fd_seq[0] += 1
        fake_fds[fd] = pid
        return fd

    def _fake_close2(fd: int) -> None:
        if fd in fake_fds:
            return
        real_close2(fd)

    with monkeypatch.context() as mp:
        mp.setattr("os.pidfd_open", _fake_open2, raising=False)
        mp.setattr(
            "signal.pidfd_send_signal",
            lambda fd, s: killed.append((fake_fds[fd], int(s))),
            raising=False,
        )
        mp.setattr("os.close", _fake_close2)
        rec_pool1 = client.freeze_device(
            "pool-1", proc_root=fake_proc, cgroup_root=fake_cg, exclusive_cgroup=True
        )
    # Symlinked cgroup refused -> fell back to SIGSTOP on ONLY pid 50001 (never 50002 or 50003)!
    assert rec_pool1.method == "sigstop"
    assert rec_pool1.pids == ((50001, 555),)
    assert killed == [(50001, int(signal.SIGSTOP))]
    assert (user_slice / "cgroup.freeze").read_text(encoding="utf-8").strip() == "0"

    # P0 #3: Leading-'-' path normalized to absolute path, timezone & negative coords safe.
    seen_cmds: list[list[str]] = []
    monkeypatch.setattr(
        "simbox.native.models.run_bounded",
        lambda cmd, **_kw: (
            seen_cmds.append(list(cmd)),
            subprocess.CompletedProcess(cmd, 0, '{"applied": true}\n', ""),
        )[1],
    )
    client.dev_ship("--upload")
    assert seen_cmds[-1][-1].startswith("/")
    with pytest.raises(HostCheckError, match="Invalid timezone"):
        client.apply_env("iphone18", timezone="--keychain-reset")
    with pytest.raises(HostCheckError, match="out of range"):
        client.apply_env("iphone18", location="999,999")
    client.apply_env("iphone18", location="-33.8688,151.2093")
    assert "--location=-33.8688,151.2093" in seen_cmds[-1]

    # P0 #4: Symlinked shader_cache_dir rejected cleanly.
    sym_paths = SimboxPaths(tmp_path / "sym-home")
    sym_paths.home.mkdir(parents=True)
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    sym_paths.shader_cache_dir.symlink_to(outside_dir)
    with pytest.raises(HostCheckError, match="symlinked"):
        apply_host_shader_cache(sym_paths, "amd")

    # P1 #6: Resource-only change (main.jsbundle) invalidates cache so --if-changed reinstalls!
    app_dir = tmp_path / "RN.app"
    app_dir.mkdir()
    (app_dir / "RN").write_bytes(_make_macho64_bytes(uuid.uuid4()))
    (app_dir / "main.jsbundle").write_text("console.log('v1');", encoding="utf-8")
    r_first = client.install_app_smart("iphone18", app_dir, if_changed=True)
    assert r_first["skipped"] is False
    (app_dir / "main.jsbundle").write_text("console.log('v2');", encoding="utf-8")
    r_res_changed = client.install_app_smart("iphone18", app_dir, if_changed=True)
    assert r_res_changed["skipped"] is False

    # Empty dir never triggers false identical=True skip.
    empty_app = tmp_path / "Empty.app"
    empty_app.mkdir()
    fp_empty = inspect_app_bundle(empty_app)
    record_app_bundle_cache(paths, "iphone18", fp_empty)
    assert diff_app_bundle_cache(paths, "iphone18", fp_empty).identical is False

    # Read-only app-cache diff does NOT create app-aot-cache directory when missing.
    ro_paths = SimboxPaths(tmp_path / "fresh-home")
    assert diff_app_bundle_cache(ro_paths, "iphone18", fp_empty).identical is False
    assert not ro_paths.app_aot_cache_dir.exists()

    # P1 #7: Java .class (0xCAFEBABE + nfat=0x00000003) is NOT misclassified as Mach-O!
    java_cls = tmp_path / "Hello.class"
    java_cls.write_bytes(struct.pack(">II", 0xCAFEBABE, 3) + b"\x00" * 64)
    assert parse_macho_uuids(java_cls) == (False, ())

    # Fat binary with 2nd slice starting past 256 KiB parses LC_UUID cleanly via pread!
    u_big = uuid.UUID("99999999-8888-7777-6666-555555555555")
    sl1 = _make_macho64_bytes(uuid.uuid4())
    sl2 = _make_macho64_bytes(u_big)
    sl2_off = 300 * 1024
    fat_big = bytearray(sl2_off + len(sl2))
    struct.pack_into(">II", fat_big, 0, 0xCAFEBABE, 2)
    struct.pack_into(">IIIII", fat_big, 8, 0x01000007, 0, 4096, len(sl1), 12)
    struct.pack_into(">IIIII", fat_big, 28, 0x0100000C, 0, sl2_off, len(sl2), 12)
    fat_big[4096 : 4096 + len(sl1)] = sl1
    fat_big[sl2_off : sl2_off + len(sl2)] = sl2
    fat_big_path = tmp_path / "BigUniversal"
    fat_big_path.write_bytes(bytes(fat_big))
    is_m_big, uuids_big = parse_macho_uuids(fat_big_path)
    assert is_m_big is True and str(u_big).upper() in uuids_big

    # P1 #8: ax-audit exit 1 propagates failure (ok=False, CLI rc=1); empty stdout surfaces stderr.
    monkeypatch.setattr(
        "simbox.native.models.run_bounded",
        lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 1, '{"issues":["contrast"]}\n', ""),
    )
    monkeypatch.setattr("simbox.cli.NativeTurboClient", lambda **_kw: client)
    assert main(["turbo", "ax-audit", "iphone18", "--json"]) == 1
    ax_out = json.loads(capsys.readouterr().out)
    assert ax_out["ok"] is False and ax_out["passed"] is False

    monkeypatch.setattr(
        "simbox.native.models.run_bounded",
        lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 1, "", "device not booted"),
    )
    with pytest.raises(SubprocessError, match="device not booted"):
        client.ax_audit("iphone18")

    # P1 #9: Unicode digit '²' and 5000-digit X raise IphoneBridgeError (never raw ValueError).
    with pytest.raises(IphoneBridgeError):
        client.tap("iphone18", "²", 10)
    with pytest.raises(IphoneBridgeError):
        client.tap("iphone18", "9" * 5000, 10)

    # P1 #10: Conflicting CLI flags explicitly rejected.
    with pytest.raises(HostCheckError, match="Conflicting"):
        client.dev_build(device="iphone18", platform_name="tvos")
    with pytest.raises(HostCheckError, match="Conflicting"):
        client.dev_ship(mac=True, upload=True)
    with pytest.raises(HostCheckError, match="only valid with --mac"):
        client.dev_ship(notarize=True)
    with pytest.raises(HostCheckError, match="Conflicting"):
        client.snapshot("iphone18", compact=True, as_json=False)
    with pytest.raises(HostCheckError, match="Conflicting"):
        client.net_mock_add("iphone18", "https://example.com", status_code=200, fail_kind="timeout")

    # P1 #11: start_device(home_timeout=86400.0) clamps wait-home timeout cleanly.
    sim_client = NativeSimulatorClient(binary_path=exe)

    wait_timeouts: list[float] = []

    def fake_boot(
        cmd: list[str], *, timeout: float, **_kw: object
    ) -> subprocess.CompletedProcess[str]:
        if cmd[1:5] == ["--phone", "iphone18", "wait", "home"]:
            wait_timeouts.append(timeout)
        output = "ok"
        if "list" in cmd:
            phone = {"name": "iphone18", "id": "1", "state": "running", "home": True}
            output = json.dumps({"schema": 1, "phones": [phone]})
        return subprocess.CompletedProcess(cmd, 0, output, "")

    monkeypatch.setattr("simbox.native.models.run_bounded", fake_boot)
    boot_max = sim_client.start_device("iphone18", home_timeout=86_400.0)
    assert wait_timeouts == [86_400.0]
    assert boot_max.reached_home is True

    # P2 #12: Shadowed rootfs mount overridden by later btrfs mount; NVK uses Mesa shader cache.
    shadow_mounts = tmp_path / "shadow_mounts"
    shadow_mounts.write_text("rootfs / rootfs rw 0 0\n/dev/nvme0n1p2 / btrfs rw 0 0\n")
    assert _detect_reflink_fstype(tmp_path, mounts_path=shadow_mounts) == "btrfs"
    nvk_env = build_turbo_gpu_env(paths, "nvidia", driver_name="NVK (Mesa 25.0)")
    assert "MESA_SHADER_CACHE_DIR" in nvk_env and "__GL_SHADER_DISK_CACHE_PATH" not in nvk_env

    # P2 #13: limits_device rejects empty values and cpu_weight=0.
    with pytest.raises(HostCheckError):
        client.limits_device("iphone18", mem_max="")
    with pytest.raises(HostCheckError):
        client.limits_device("iphone18", cpu_weight=0)

    # Round 2 #1: Dotted device-name collision, .slice rejection, child sub-cgroup,
    # empty cgroup.procs, and oversized/multi-chunk cgroup.procs all fail closed!
    from simbox.turbo.freeze import _cgroup_leaf_matches_device, _open_dedicated_cgroup_freeze_fd

    assert _cgroup_leaf_matches_device("x86sim-pool.scope", "pool") is True
    assert _cgroup_leaf_matches_device("x86sim-pool.service", "pool") is True
    assert _cgroup_leaf_matches_device("x86sim-pool.1.scope", "pool") is False
    assert _cgroup_leaf_matches_device("x86sim-pool.slice", "pool") is False

    cg_r2 = tmp_path / "cg_r2"
    leaf_r2 = cg_r2 / "user.slice" / "x86sim-pool.scope"
    leaf_r2.mkdir(parents=True)
    freeze_r2 = leaf_r2 / "cgroup.freeze"
    freeze_r2.write_text("0\n", encoding="utf-8")
    procs_r2 = leaf_r2 / "cgroup.procs"

    # Empty cgroup.procs -> refused!
    procs_r2.write_text("", encoding="utf-8")
    with pytest.raises(IphoneBridgeError, match="empty"):
        _open_dedicated_cgroup_freeze_fd(
            freeze_r2, "pool", cgroup_root=cg_r2, allowed_pids=frozenset({50001})
        )

    # Multi-chunk (>4096 bytes) cgroup.procs with foreign PID at the very end -> refused!
    many_pids = "\n".join(["50001"] * 900 + ["99999"]) + "\n"
    assert len(many_pids) > 4096
    procs_r2.write_text(many_pids, encoding="utf-8")
    with pytest.raises(IphoneBridgeError, match="non-device PID '99999'"):
        _open_dedicated_cgroup_freeze_fd(
            freeze_r2, "pool", cgroup_root=cg_r2, allowed_pids=frozenset({50001})
        )

    # Oversized (>65536 bytes) cgroup.procs -> fails closed!
    procs_r2.write_text("50001\n" * 12000, encoding="utf-8")
    with pytest.raises(IphoneBridgeError, match="exceeded 65536 bytes"):
        _open_dedicated_cgroup_freeze_fd(
            freeze_r2, "pool", cgroup_root=cg_r2, allowed_pids=frozenset({50001})
        )

    # Child sub-cgroup directory inside leaf -> refused!
    procs_r2.write_text("50001\n", encoding="utf-8")
    (leaf_r2 / "child.scope").mkdir()
    with pytest.raises(IphoneBridgeError, match="child sub-cgroup"):
        _open_dedicated_cgroup_freeze_fd(
            freeze_r2, "pool", cgroup_root=cg_r2, allowed_pids=frozenset({50001})
        )

    # Round 2 #2: Symlinked SIMBOX_HOME works cleanly, while symlinked mesa or env.sh fails closed!
    real_home = tmp_path / "nvme-simbox"
    real_home.mkdir()
    link_home = tmp_path / "symlink-simbox"
    link_home.symlink_to(real_home)
    link_paths = SimboxPaths(link_home)
    env_ok, _ = apply_host_shader_cache(link_paths, "amd")
    assert "MESA_SHADER_CACHE_DIR" in env_ok
    assert (link_paths.shader_cache_dir / "env.sh").is_file()

    # Symlinked mesa subdir inside real shader-cache -> refused!
    (link_paths.shader_cache_dir / "mesa").rmdir()
    (link_paths.shader_cache_dir / "mesa").symlink_to(outside_dir)
    with pytest.raises(HostCheckError, match="symlinked"):
        apply_host_shader_cache(link_paths, "amd")

    # Symlinked env.sh -> refused!
    (link_paths.shader_cache_dir / "mesa").unlink()
    (link_paths.shader_cache_dir / "env.sh").unlink()
    (link_paths.shader_cache_dir / "env.sh").symlink_to(victim)
    with pytest.raises(HostCheckError, match="symlink or non-regular"):
        apply_host_shader_cache(link_paths, "amd")


def test_coderabbit_major_and_minor_turbo_regressions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression coverage for CodeRabbit PR #11 Major & Minor findings in turbo.py."""
    from simbox.cli import main
    from simbox.turbo import (
        AppBundleFingerprint,
        FrozenDeviceRecord,
        MachOBinarySlice,
        parse_macho_uuids,
    )

    paths = SimboxPaths(tmp_path / "simbox-home")
    exe = _make_fake_exe(tmp_path)
    client = NativeTurboClient(binary_path=exe, paths=paths)

    # 1. Non-string freeze method returns None without raising TypeError.
    assert (
        FrozenDeviceRecord.from_dict(
            {"device": "iphone18", "method": [], "frozen_at": "2026-12-10T00:00:00Z"}
        )
        is None
    )

    # 2. Thaw retires stale record when recorded cgroup no longer exists (ENOENT),
    #    while preserving record on PermissionError.
    fake_cg = tmp_path / "cg-gone"
    cg_leaf = fake_cg / "user.slice" / "x86sim-iphone18.scope"
    cg_leaf.mkdir(parents=True)
    cg_freeze = cg_leaf / "cgroup.freeze"
    cg_freeze.write_text("1\n", encoding="utf-8")
    cg_st = cg_leaf.stat()
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True)
    state_file = paths.native_freeze_dir / "iphone18.json"
    rec_gone = FrozenDeviceRecord(
        device="iphone18",
        method="cgroup_v2",
        frozen_at="2026-12-10T00:00:00Z",
        cgroup_freeze_file=str(cg_freeze),
        pids=((42424, 999),),
        cgroup_dev=cg_st.st_dev,
        cgroup_ino=cg_st.st_ino,
    )
    state_file.write_text(json.dumps(rec_gone.to_dict()), encoding="utf-8")
    # Remove the cgroup directory to simulate reboot / empty frozen cgroup removal.
    cg_freeze.unlink()
    cg_leaf.rmdir()
    wake_gone = client.thaw_device("iphone18", cgroup_root=fake_cg)
    assert wake_gone["stale_record_retired"] is True
    assert wake_gone["cgroup_unfrozen"] is False
    assert not state_file.exists()

    # PermissionError preserves the freeze record so operator can still recover!
    cg_leaf.mkdir()
    cg_freeze.write_text("1\n", encoding="utf-8")
    cg_st2 = cg_leaf.stat()
    rec_perm = FrozenDeviceRecord(
        device="iphone18",
        method="cgroup_v2",
        frozen_at="2026-12-10T00:00:00Z",
        cgroup_freeze_file=str(cg_freeze),
        pids=((42424, 999),),
        cgroup_dev=cg_st2.st_dev,
        cgroup_ino=cg_st2.st_ino,
    )
    state_file.write_text(json.dumps(rec_perm.to_dict()), encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(
            "simbox.turbo.freeze._open_dedicated_cgroup_handles",
            lambda *_a, **_kw: (_ for _ in ()).throw(IphoneBridgeError("Permission denied")),
        )
        with pytest.raises(IphoneBridgeError, match="Permission denied"):
            client.thaw_device("iphone18", cgroup_root=fake_cg)
    assert state_file.exists()
    state_file.unlink()

    # 3. Fat Mach-O in-memory parser must NOT read past declared slice_size (32 bytes).
    u_past = uuid.uuid4()
    inner_macho = _make_macho64_bytes(u_past)
    fat_hdr = struct.pack(">II", 0xCAFEBABE, 1)
    # Declare slice_size=32 (header only, excludes LC_UUID at byte 32..56!).
    fat_ent = struct.pack(">IIIII", 0x0100000C, 0, 28, 32, 0)
    fat_file = tmp_path / "sliced.bin"
    fat_file.write_bytes(fat_hdr + fat_ent + inner_macho)
    ok_fat, uuids_fat = parse_macho_uuids(fat_file)
    assert ok_fat is True
    assert uuids_fat == ()

    # 4. Serialized AOT cache byte-limit eviction preserves existing entries when a giant entry
    #    cannot fit, and evicts oldest entries until serialized JSON fits!
    with monkeypatch.context() as mp:
        mp.setattr("simbox.turbo.macho._MAX_AOT_CACHE_INDEX_BYTES", 900)
        small_fp1 = AppBundleFingerprint(
            app_path="/a.app",
            bundle_name="A.app",
            bundle_sha256="1" * 64,
            total_macho_bytes=10,
            slices=(MachOBinarySlice("A", "main", 10, "a" * 64),),
        )
        small_fp2 = AppBundleFingerprint(
            app_path="/b.app",
            bundle_name="B.app",
            bundle_sha256="2" * 64,
            total_macho_bytes=10,
            slices=(MachOBinarySlice("B", "main", 10, "b" * 64),),
        )
        record_app_bundle_cache(paths, "iphone18", small_fp1)
        record_app_bundle_cache(paths, "iphone18", small_fp2)
        idx_bytes = (paths.app_aot_cache_dir / "index.json").read_bytes()
        assert len(idx_bytes) <= 900
        # Giant single entry exceeding 900 bytes must be omitted without wiping existing entries!
        giant_fp = AppBundleFingerprint(
            app_path="/giant.app",
            bundle_name="Giant.app",
            bundle_sha256="3" * 64,
            total_macho_bytes=100,
            slices=tuple(
                MachOBinarySlice(f"Fw{i}.dylib", "dylib", 10, "c" * 64) for i in range(15)
            ),
        )
        record_app_bundle_cache(paths, "iphone18", giant_fp)
        after_giant = json.loads((paths.app_aot_cache_dir / "index.json").read_text("utf-8"))
        assert "iphone18:Giant.app" not in after_giant["entries"]
        assert len(after_giant["entries"]) >= 1

    # 5. Cache scan limit fallback + cache write error reporting during install_app_smart.
    app_ok = tmp_path / "Ok.app"
    app_ok.mkdir()
    (app_ok / "Ok").write_bytes(_make_macho64_bytes(uuid.uuid4()))
    with monkeypatch.context() as mp:
        mp.setattr("simbox.turbo.macho._MAX_BUNDLE_WALK_FILES", 0)
        mp.setattr(
            "simbox.native.models.run_bounded",
            lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, "installed ok\n", ""),
        )
        res_over_cap = client.install_app_smart("iphone18", app_ok, if_changed=True)
    assert res_over_cap["installed"] is True
    assert res_over_cap["skipped"] is False
    assert res_over_cap["cache_updated"] is False
    assert "cache_warning" in res_over_cap

    with monkeypatch.context() as mp:
        mp.setattr(
            "simbox.native.models.run_bounded",
            lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, "installed ok\n", ""),
        )
        mp.setattr(
            "simbox.turbo.runtime.record_app_bundle_cache",
            lambda *_a, **_kw: (_ for _ in ()).throw(HostCheckError("disk full")),
        )
        res_cache_err = client.install_app_smart("iphone18", app_ok, if_changed=False)
    assert res_cache_err["installed"] is True
    assert res_cache_err["cache_updated"] is False
    assert "App installed, but cache index update failed" in res_cache_err["cache_warning"]

    # 6. Explicit MESA_SHADER_CACHE_DISABLE=true marks shader cache tunable even after --apply.
    with monkeypatch.context() as mp:
        mp.setenv("MESA_SHADER_CACHE_DISABLE", "true")
        mp.setattr("platform.machine", lambda: "x86_64")
        mp.setattr("simbox.turbo.host_tune.has_usable_udmabuf", lambda: True)
        rep_dis = audit_host_turbo(
            SimboxPaths(tmp_path / "dis-home"),
            gpus=({"vendor_id": "0x1002", "device_name": "AMD", "driver_name": "radv"},),
            apply_userspace=True,
        )
    sc_item = next(it for it in rep_dis.items if it.key == "shader_cache")
    assert sc_item.status == "tunable"
    assert "disabled" in sc_item.summary.lower()

    # 7. Empty --value="" allowed in wait_for/expect, spaces allowed in dev_convert --target,
    #    and `snapshot --compact` emits single-line JSON!
    seen_args: list[list[str]] = []
    with monkeypatch.context() as mp:
        mp.setattr(
            "simbox.native.models.run_bounded",
            lambda cmd, **_kw: (
                seen_args.append(list(cmd)),
                subprocess.CompletedProcess(cmd, 0, "PASS\n", ""),
            )[1],
        )
        client.wait_for("iphone18", "Email", value="")
        assert "--value=" in seen_args[-1]
        ok_exp, _ = client.expect("iphone18", "Email", value="")
        assert ok_exp is True
        assert "--value=" in seen_args[-1]
        client.dev_convert(tmp_path / "Demo.xcodeproj", target="Demo App")
        assert "Demo App" in seen_args[-1]

    class CompactStub:
        def __init__(self, **_kw: Any) -> None:
            pass

        def snapshot(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"app": "SpringBoard", "elements": [{"ref": "@e1"}]}

    with monkeypatch.context() as mp:
        mp.setattr("simbox.cli.NativeTurboClient", CompactStub)
        assert main(["turbo", "snapshot", "iphone18", "--compact"]) == 0
    compact_out = capsys.readouterr().out.strip()
    assert "\n" not in compact_out
    assert json.loads(compact_out)["app"] == "SpringBoard"

    # 8. KeyboardInterrupt during _wait_cgroup_frozen reverts cgroup.freeze to 0,
    #    and failed persistence of uncertain freeze record reports exact manual recovery path!
    kb_proc = tmp_path / "proc-kb"
    kb_cg = tmp_path / "cg-kb"
    kb_uid = os.geteuid()
    kb_pdir = kb_proc / "61111"
    kb_pdir.mkdir(parents=True)
    (kb_pdir / "status").write_text(f"Uid:\t{kb_uid}\t{kb_uid}\t{kb_uid}\t{kb_uid}\n")
    (kb_pdir / "stat").write_text("61111 (x86sim) S " + " ".join(["0"] * 18) + " 777 0 0\n")
    (kb_pdir / "cmdline").write_bytes(b"/opt/x86sim/simhost /var/device-a64-kbdev/data\x00")
    (kb_pdir / "cgroup").write_text("0::/user.slice/x86sim-kbdev.scope\n")
    kb_leaf = kb_cg / "user.slice" / "x86sim-kbdev.scope"
    kb_leaf.mkdir(parents=True)
    kb_freeze = kb_leaf / "cgroup.freeze"
    kb_freeze.write_text("0\n", encoding="utf-8")
    (kb_leaf / "cgroup.procs").write_text("61111\n", encoding="utf-8")
    (kb_leaf / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="utf-8")

    with monkeypatch.context() as mp:
        mp.setattr("os.getpid", lambda: 1001)
        mp.setattr("os.getppid", lambda: 1000)
        mp.setattr(
            "simbox.native.models.run_bounded",
            lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, '{"processes":[]}', ""),
        )
        mp.setattr(
            "simbox.turbo.freeze._wait_cgroup_frozen",
            lambda *_a, **_kw: (_ for _ in ()).throw(KeyboardInterrupt()),
        )
        with pytest.raises(KeyboardInterrupt):
            client.freeze_device(
                "kbdev", proc_root=kb_proc, cgroup_root=kb_cg, exclusive_cgroup=True
            )
    assert kb_freeze.read_text(encoding="utf-8").strip() == "0"
    assert not (paths.native_freeze_dir / "kbdev.json").exists()

    # If both revert and state-file save fail, error reports manual echo 0 > <cg_file> recovery!
    from simbox.turbo.freeze import _CgroupFreezeUncertainError

    with monkeypatch.context() as mp:
        mp.setattr("os.getpid", lambda: 1001)
        mp.setattr("os.getppid", lambda: 1000)
        mp.setattr(
            "simbox.native.models.run_bounded",
            lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, '{"processes":[]}', ""),
        )
        mp.setattr(
            "simbox.turbo.pool._write_cgroup_freeze_value",
            lambda *_a, **_kw: (_ for _ in ()).throw(
                _CgroupFreezeUncertainError("uncertain", cgroup_dev=1, cgroup_ino=2)
            ),
        )
        mp.setattr(
            "simbox.turbo.pool.atomic_write_json",
            lambda *_a, **_kw: (_ for _ in ()).throw(OSError("ENOSPC")),
        )
        with pytest.raises(IphoneBridgeError, match=r"echo 0 > .*cgroup\.freeze"):
            client.freeze_device(
                "kbdev", proc_root=kb_proc, cgroup_root=kb_cg, exclusive_cgroup=True
            )

    # 9. audit_host_turbo(..., apply_userspace=True, vulkan_probe_ok=False) preserves existing
    #    env.sh (never clobbers with empty file) and keeps shader_cache tunable.
    unk_paths = SimboxPaths(tmp_path / "unk-home")
    unk_paths.shader_cache_dir.mkdir(parents=True)
    (unk_paths.shader_cache_dir / "mesa").mkdir()
    existing_env = unk_paths.shader_cache_dir / "env.sh"
    existing_env.write_text("export MESA_SHADER_CACHE_DIR=/keep\n", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr("platform.machine", lambda: "x86_64")
        rep_unk = audit_host_turbo(unk_paths, gpus=(), apply_userspace=True, vulkan_probe_ok=False)
    assert rep_unk.gpu_vendor == "unknown"
    assert rep_unk.applied_actions == ()
    assert existing_env.read_text(encoding="utf-8") == "export MESA_SHADER_CACHE_DIR=/keep\n"
    sc_unk = next(it for it in rep_unk.items if it.key == "shader_cache")
    assert sc_unk.status == "tunable"

    # 10. _is_app_installed_on_device fails closed on negative/ambiguous strings.
    for fake_out, expected_ok in (
        ("uninstalled\n", False),
        ("not_installed\n", False),
        ("not-installed\n", False),
        ("installed: 0\n", False),
        ("installed=0\n", False),
        ("installed: unknown\n", False),
        ("installed: yes\n", True),
        ("installed=true\n", True),
        ("installed\n", True),
        ('{"installed": true}\n', True),
        ('{"installed": false}\n', False),
    ):
        with monkeypatch.context() as mp:
            mp.setattr(
                "simbox.native.models.run_bounded",
                lambda cmd, _o=fake_out, **_kw: subprocess.CompletedProcess(cmd, 0, _o, ""),
            )
            assert client._is_app_installed_on_device("iphone18", "com.example.app") is expected_ok

    # 11. Scan-limit fallback invalidates prior cache so reverting to v1 does NOT wrongly skip!
    revert_app = tmp_path / "Revert.app"
    revert_app.mkdir()
    (revert_app / "Info.plist").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<plist version="1.0"><dict>'
        "<key>CFBundleIdentifier</key><string>com.example.revert</string>"
        "</dict></plist>\n",
        encoding="utf-8",
    )
    (revert_app / "Revert").write_bytes(_make_macho64_bytes(uuid.uuid4()))
    rev_installs: list[list[str]] = []

    def fake_rev_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        if "app-state" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "installed: yes\n", "")
        rev_installs.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, "installed ok\n", "")

    with monkeypatch.context() as mp:
        mp.setattr("simbox.native.models.run_bounded", fake_rev_run)
        r_v1 = client.install_app_smart("iphone18", revert_app, if_changed=True)
        assert r_v1["skipped"] is False
        # Oversized v2 triggers scan-limit fallback and invalidates cached v1!
        with monkeypatch.context() as mp2:
            mp2.setattr("simbox.turbo.macho._MAX_BUNDLE_WALK_FILES", 1)
            r_v2 = client.install_app_smart("iphone18", revert_app, if_changed=True)
        assert r_v2["skipped"] is False
        assert r_v2["cache_updated"] is False
        # Reverting back to v1 MUST reinstall (not skip via stale v1 cache)!
        r_v1_back = client.install_app_smart("iphone18", revert_app, if_changed=True)
        assert r_v1_back["skipped"] is False
    assert len(rev_installs) == 3


def test_dev_extended_wrappers_and_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from simbox.turbo import parse_dev_env_exports

    fake_bin = tmp_path / "x86sim"
    fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_bin.chmod(0o755)
    paths = SimboxPaths(home=tmp_path / "simbox_home")
    client = NativeTurboClient(paths=paths, binary_path=fake_bin)

    calls: list[tuple[list[str], dict[str, Any]]] = []

    def fake_run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        calls.append((list(cmd), dict(kw)))
        if "projects" in cmd:
            return subprocess.CompletedProcess(
                cmd, 0, '{"schema": 1, "projects": [{"name": "Demo", "path": "/tmp/Demo"}]}\n', ""
            )
        if "env" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                "export PATH='/opt/swift/bin:/usr/bin'\nexport XTOOL_HOME='/tmp/xtool'\n",
                "",
            )
        return subprocess.CompletedProcess(cmd, 0, "ok\n", "")

    monkeypatch.setattr("simbox.native.models.run_bounded", fake_run)
    monkeypatch.setattr("subprocess.run", fake_run)

    # 1. dev_setup with --mode no-xcode --ipsw --device
    assert (
        client.dev_setup(
            "toolchain",
            mode="no-xcode",
            ipsw="24B8117",
            device_model="iPhone18,2",
        )
        == "ok"
    )
    assert calls[-1][0][1:] == [
        "dev",
        "setup",
        "toolchain",
        "--mode",
        "no-xcode",
        "--ipsw=24B8117",
        "--device",
        "iPhone18,2",
    ]
    assert client.dev_setup("toolchain", mode="no-xcode", ipsw="") == "ok"
    assert calls[-1][0][1:] == ["dev", "setup", "toolchain", "--mode", "no-xcode", "--ipsw"]
    assert client.dev_setup("metal") == "ok"
    assert calls[-1][0][1:] == ["dev", "setup", "metal"]

    # Conflicting dev_setup options rejected
    for bad_kw in (
        {"mode": "no-xcode", "xip_path": tmp_path / "Xcode.xip"},
        {"mode": "full", "ipsw": ""},
        {"mode": "no-xcode", "device_model": "iPhone18,2"},
        {"xip_path": tmp_path / "Xcode.xip", "ipsw": ""},
        {"mode": "no-xcode", "ipsw": "-evil"},
        {"mode": "no-xcode", "ipsw": "../bad"},
    ):
        with pytest.raises(HostCheckError):
            client.dev_setup("toolchain", **bad_kw)

    # 2. dev_auth (interactive vs captured)
    assert client.dev_auth(interactive=True) == ""
    assert calls[-1][0][1:] == ["dev", "auth"]
    assert "max_bytes" not in calls[-1][1]
    assert client.dev_auth(interactive=False) == "ok"
    assert calls[-1][1]["max_bytes"] > 0

    # 3. dev_env + parse_dev_env_exports
    raw_env = client.dev_env()
    parsed = parse_dev_env_exports(raw_env)
    assert parsed == {"PATH": "/opt/swift/bin:/usr/bin", "XTOOL_HOME": "/tmp/xtool"}
    assert parse_dev_env_exports("# comment\nexport 1BAD=x\nexport OK='a b'\n") == {"OK": "a b"}

    # 4. dev_projects
    proj_doc = client.dev_projects()
    assert proj_doc["schema"] == 1
    assert proj_doc["projects"][0]["name"] == "Demo"

    # 5. dev_pod
    pod_dir = tmp_path / "ios"
    pod_dir.mkdir()
    assert client.dev_pod(["install", "--repo-update"], project_dir=pod_dir) == "ok"
    assert calls[-1][0][1:] == ["dev", "pod", str(pod_dir.absolute()), "install", "--repo-update"]
    assert client.dev_pod(["--version"]) == "ok"
    assert calls[-1][0][1:] == ["dev", "pod", "--version"]
    with pytest.raises(HostCheckError):
        client.dev_pod([])
    with pytest.raises(HostCheckError):
        client.dev_pod("install")  # type: ignore[arg-type]
    with pytest.raises(HostCheckError):
        client.dev_pod(["install\x00bad"])

    # 6. dev_nosdk
    assert client.dev_nosdk("swiftui-build", ["-Onone", "-o", "/tmp/out", "App.swift"]) == "ok"
    assert calls[-1][0][1:] == [
        "dev",
        "nosdk",
        "swiftui-build",
        "-Onone",
        "-o",
        "/tmp/out",
        "App.swift",
    ]
    with pytest.raises(HostCheckError):
        client.dev_nosdk("rm-rf")
    with pytest.raises(HostCheckError):
        client.dev_nosdk("cc", ["bad\narg"])

    # 7. dev_flutter build / ship
    fl_dir = tmp_path / "my_flutter"
    fl_dir.mkdir()
    assert (
        client.dev_flutter_build(
            fl_dir,
            simulator=True,
            dart_defines=["API_URL=https://example.com", "ENV=dev"],
        )
        == "ok"
    )
    assert calls[-1][0][1:] == [
        "dev",
        "flutter",
        "build",
        "--simulator",
        "--",
        str(fl_dir.absolute()),
        "API_URL=https://example.com",
        "ENV=dev",
    ]
    assert client.dev_flutter_ship(fl_dir, upload=True) == "ok"
    assert calls[-1][0][1:] == ["dev", "flutter", "ship", "--upload", "--", str(fl_dir.absolute())]
    with pytest.raises(HostCheckError):
        client.dev_flutter_build(fl_dir, install=True, simulator=True)
    with pytest.raises(HostCheckError):
        client.dev_flutter_build(fl_dir, dart_defines=["--evil=1"])
    with pytest.raises(HostCheckError):
        client.dev_flutter_build(fl_dir, dart_defines=["MISSING_EQUALS"])

    # 8. dev_device deploy / symbolicate / tailnet-pair / tailnet / lldb-shadow
    app_dir = tmp_path / "MyApp"
    app_dir.mkdir()
    ipa = tmp_path / "App.ipa"
    ipa.write_bytes(b"zip")
    sym_dir = tmp_path / "crashes"

    assert (
        client.dev_device_deploy(
            app_dir,
            lldb=True,
            use_sudo=True,
            udid="00008130-001234567890001E",
            interactive=True,
        )
        == ""
    )
    assert calls[-1][0][1:] == [
        "dev",
        "device",
        "--lldb",
        "--sudo",
        "--udid",
        "00008130-001234567890001E",
    ]
    assert calls[-1][1]["cwd"] == str(app_dir.absolute())
    assert "max_bytes" not in calls[-1][1]

    assert (
        client.dev_device_deploy(
            rsd=("fd7a:115c:a1e0::1", 49152, ipa),
            console=30,
            symbolicate=sym_dir,
        )
        == "ok"
    )
    assert calls[-1][0][1:] == [
        "dev",
        "device",
        "--rsd",
        "fd7a:115c:a1e0::1",
        "49152",
        str(ipa.absolute()),
        "--console=30",
        f"--symbolicate={sym_dir.absolute()}",
    ]

    assert (
        client.dev_device_deploy(
            over_tailnet=("iphone.tail123.ts.net", ipa),
            console=True,
            symbolicate=True,
        )
        == "ok"
    )
    assert calls[-1][0][1:] == [
        "dev",
        "device",
        "--over-tailnet",
        "iphone.tail123.ts.net",
        str(ipa.absolute()),
        "--console",
        "--symbolicate",
    ]

    # Conflicting / injection inputs rejected for dev_device_deploy
    for bad_dev_kw in (
        {"lldb": True, "attach": True},
        {"use_sudo": True},
        {"rsd": ("10.0.0.1", 49152, ipa), "over_tailnet": ("10.0.0.1", ipa)},
        {"lldb": True, "over_tailnet": ("10.0.0.1", ipa)},
        {"console": 10},
        {"symbolicate": True},
        {"udid": "--evil"},
        {"rsd": ("-badhost", 49152, ipa)},
        {"rsd": ("fe80::1%;evil", 49152, ipa)},
        {"rsd": ("10.0.0.1", True, ipa)},
        {"rsd": ("10.0.0.1", 0, ipa)},
        {"rsd": ("10.0.0.1", 70000, ipa)},
        {"over_tailnet": ("bad host", ipa)},
        {"over_tailnet": ("10.0.0.1", ipa), "console": 0},
    ):
        with pytest.raises(HostCheckError):
            client.dev_device_deploy(**bad_dev_kw)

    # symbolicate, tailnet-pair, tailnet, lldb-shadow
    rep = tmp_path / "crash.ips"
    macho = tmp_path / "App"
    assert client.dev_device_symbolicate(rep, binaries=[macho]) == "ok"
    assert calls[-1][0][1:] == [
        "dev",
        "device",
        "symbolicate",
        "--binary",
        str(macho.absolute()),
        "--",
        str(rep.absolute()),
    ]
    assert client.dev_device_tailnet_pair(interactive=False) == "ok"
    assert calls[-1][0][1:] == ["dev", "device", "tailnet-pair"]

    assert (
        client.dev_device_tailnet(
            "fe80::1%en0",
            port=49155,
            hold=120,
            udid="00008130-001234567890001E",
        )
        == "ok"
    )
    assert calls[-1][0][1:] == [
        "dev",
        "device",
        "tailnet",
        "--port",
        "49155",
        "--hold",
        "120",
        "--udid",
        "00008130-001234567890001E",
        "--",
        "fe80::1%en0",
    ]
    with pytest.raises(HostCheckError):
        client.dev_device_tailnet("iphone.ts.net", hold=True)  # type: ignore[arg-type]
    with pytest.raises(HostCheckError):
        client.dev_device_tailnet("iphone.ts.net", hold=0)
    with pytest.raises(HostCheckError):
        client.dev_device_tailnet("fe80::1%$(id)")

    assert client.dev_device_lldb_shadow() == "ok"
    assert calls[-1][0][1:] == ["dev", "device", "lldb-shadow"]

    # 9. Interactive AppImage enables APPIMAGE_EXTRACT_AND_RUN=1 unless explicitly set,
    #    and interrupts (KeyboardInterrupt / exit 130 / -SIGINT) fail nonzero instead of 0.
    appimage_bin = tmp_path / "x86sim.AppImage"
    appimage_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    appimage_bin.chmod(0o755)
    app_client = NativeTurboClient(paths=paths, binary_path=appimage_bin)
    monkeypatch.delenv("APPIMAGE_EXTRACT_AND_RUN", raising=False)
    app_client.dev_auth(interactive=True)
    assert calls[-1][1]["env"]["APPIMAGE_EXTRACT_AND_RUN"] == "1"

    monkeypatch.setenv("APPIMAGE_EXTRACT_AND_RUN", "0")
    app_client.dev_auth(interactive=True)
    assert calls[-1][1]["env"]["APPIMAGE_EXTRACT_AND_RUN"] == "0"

    def raise_sigint(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        raise KeyboardInterrupt

    from simbox.errors import SubprocessError

    deploy_dir = tmp_path / "DeployApp"
    monkeypatch.setattr("subprocess.run", raise_sigint)
    with pytest.raises(KeyboardInterrupt):
        app_client.dev_device_deploy(deploy_dir, lldb=True, interactive=True)

    for interrupted_rc in (130, -2):
        monkeypatch.setattr(
            "subprocess.run",
            lambda cmd, rc=interrupted_rc, **_kw: subprocess.CompletedProcess(cmd, rc),
        )
        with pytest.raises(SubprocessError) as exc_info:
            app_client.dev_device_deploy(deploy_dir, lldb=True, interactive=True)
        assert exc_info.value.returncode == interrupted_rc


@pytest.mark.parametrize("cgroup", [True, False], ids=["cgroup", "sigstop"])
@pytest.mark.parametrize("failure", [KeyboardInterrupt, RuntimeError])
@pytest.mark.parametrize("rollback_fails", [True, False])
def test_freeze_rolls_back_interrupted_identity_probe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    cgroup: bool,
    failure: type[BaseException],
    rollback_fails: bool,
) -> None:
    """An exception after freezing must not strand a device without a thaw record."""
    paths = SimboxPaths(tmp_path / "simbox-home")
    events: list[str] = []
    cg_file = tmp_path / "cgroup.freeze"
    state_file = paths.native_freeze_dir / "phone.json"
    block_thaw = rollback_fails
    observed: list[dict[str, Any]] = []

    def inventory() -> list[dict[str, str]]:
        if events:
            if state_file.exists():
                observed.append(json.loads(state_file.read_text(encoding="utf-8")))
            raise failure("post-freeze inventory")
        return [{"id": "11111111-aaaa-4bbb-8ccc-111111111111", "name": "phone"}]

    def write_freeze(path: Path, value: str, **kwargs: Any) -> tuple[int, int]:
        assert path == cg_file
        if value == "0":
            assert kwargs["expected_identity"] == (41, 52)
        events.append(value)
        if value == "0" and block_thaw:
            raise IphoneBridgeError("unfreeze failed")
        return 41, 52

    def send_signal(fd: int, sig: int) -> None:
        events.append(signal.Signals(sig).name)
        if sig == signal.SIGCONT and block_thaw:
            raise PermissionError("resume failed")

    client = NativeTurboClient(paths=paths, list_devices_fn=inventory)
    monkeypatch.setattr(client, "ps", lambda *_a, **_kw: {"processes": [{"linux_pid": 42424}]})
    monkeypatch.setattr(
        "simbox.turbo.pool._discover_device_pids", lambda *_a, **_kw: [(42424, 98765)]
    )
    monkeypatch.setattr(
        "simbox.turbo.pool._find_dedicated_cgroup_freeze_file", lambda *_a, **_kw: cg_file
    )
    monkeypatch.setattr("simbox.turbo.pool._write_cgroup_freeze_value", write_freeze)
    monkeypatch.setattr(
        "simbox.turbo.pool._open_verified_pidfd",
        lambda *_a, **_kw: os.open(os.devnull, os.O_RDONLY),
    )
    monkeypatch.setattr(signal, "pidfd_send_signal", send_signal, raising=False)

    with pytest.raises(failure, match="post-freeze inventory"):
        client.freeze_device("phone", exclusive_cgroup=cgroup)
    assert events == (["1", "0"] if cgroup else ["SIGSTOP", "SIGCONT"])
    if rollback_fails:
        assert state_file.is_file()
        assert json.loads(state_file.read_text(encoding="utf-8")) == observed[0]
        block_thaw = False
        result = client.thaw_device("phone")
        if cgroup:
            assert result["cgroup_unfrozen"] is True
        else:
            assert result["resumed_processes"] == 1
    assert not state_file.exists()
    assert len(observed) == 1
    assert observed[0].get("device_uuid") is None
    assert observed[0]["pids"] == [{"pid": 42424, "starttime": 98765}]


@pytest.mark.parametrize("fail_write", [1, 2])
@pytest.mark.parametrize("partial", [True, False])
def test_freeze_metadata_write_failure_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail_write: int, partial: bool
) -> None:
    """A partial rollback keeps the original process identities available to thaw."""
    from simbox.turbo import pool as turbo_pool

    paths = SimboxPaths(tmp_path / "simbox-home")
    state_file = paths.native_freeze_dir / "phone.json"
    uid = "11111111-aaaa-4bbb-8ccc-111111111111"
    client = NativeTurboClient(paths=paths, list_devices_fn=lambda: [{"id": uid, "name": "phone"}])
    original_write = turbo_pool.atomic_write_json
    writes = 0
    resumes = 0

    def write(path: Path, payload: Any) -> None:
        nonlocal writes
        writes += 1
        if writes == fail_write:
            raise OSError("metadata failure")
        original_write(path, payload)

    def send_signal(fd: int, sig: int) -> None:
        nonlocal resumes
        if sig == signal.SIGCONT:
            resumes += 1
            if partial and resumes == 1:
                raise PermissionError("first resume failed")

    pids = [(42424, 98765), (42425, 98766)]
    monkeypatch.setattr(client, "ps", lambda *_a, **_kw: {"processes": []})
    monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: pids)
    monkeypatch.setattr(
        turbo_pool, "_open_verified_pidfd", lambda *_a, **_kw: os.open(os.devnull, os.O_RDONLY)
    )
    monkeypatch.setattr(signal, "pidfd_send_signal", send_signal, raising=False)
    monkeypatch.setattr(turbo_pool, "atomic_write_json", write)
    with pytest.raises(IphoneBridgeError, match="metadata failure"):
        client.freeze_device("phone", exclusive_cgroup=False)
    assert resumes == 2
    if partial:
        (record,) = client.list_frozen_devices()
        assert record.pids == tuple(pids) and record.device_uuid is None
        assert client.thaw_device("phone")["resumed_processes"] == 2
    assert not state_file.exists()


@pytest.mark.parametrize(
    ("doc", "expect_valid"),
    [
        (
            {
                "device": "phone",
                "method": "sigstop",
                "frozen_at": "2026-12-14T00:00:00Z",
                "pids": [],
                "device_uuid": "11111111-aaaa-4bbb-8ccc-111111111111",
            },
            False,
        ),
        (
            {
                "device": "phone",
                "method": "sigstop",
                "frozen_at": "2026-12-14T00:00:00Z",
                "pids": [{"pid": 1, "starttime": 12}, {"pid": True, "starttime": 51}],
                "device_uuid": "11111111-aaaa-4bbb-8ccc-111111111111",
            },
            False,
        ),
        (
            {
                "device": "phone",
                "method": "cgroup_v2",
                "frozen_at": "2026-12-14T00:00:00Z",
                "cgroup_freeze_file": None,
                "cgroup_dev": 10,
                "cgroup_ino": 20,
                "device_uuid": "11111111-aaaa-4bbb-8ccc-111111111111",
            },
            False,
        ),
        (
            {
                "device": "phone",
                "method": "cgroup_v2",
                "frozen_at": "2026-12-14T00:00:00Z",
                "cgroup_freeze_file": "/sys/fs/cgroup/simbox/phone/cgroup.freeze",
                "device_uuid": "11111111-aaaa-4bbb-8ccc-111111111111",
            },
            False,
        ),
        (
            {
                "device": "phone",
                "method": "sigstop",
                "frozen_at": "2026-12-14T00:00:00Z",
                "pids": [{"pid": 42424, "starttime": 98765}],
                "device_uuid": "11111111-aaaa-4bbb-8ccc-111111111111",
            },
            True,
        ),
        (
            {
                "device": "phone",
                "method": "cgroup_v2",
                "frozen_at": "2026-12-14T00:00:00Z",
                "cgroup_freeze_file": "/sys/fs/cgroup/simbox/phone/cgroup.freeze",
                "cgroup_dev": 10,
                "cgroup_ino": 20,
                "pids": [],
                "device_uuid": "11111111-aaaa-4bbb-8ccc-111111111111",
            },
            True,
        ),
    ],
)
def test_frozen_device_record_rejects_missing_method_target(
    doc: dict[str, Any], expect_valid: bool
) -> None:
    """CR R59 #1: FrozenDeviceRecord.from_dict() requires usable method-specific targets."""
    from simbox.turbo import FrozenDeviceRecord

    rec = FrozenDeviceRecord.from_dict(doc)
    assert (rec is not None) is expect_valid


@pytest.mark.parametrize("record_uuid_mode", ["foreign", "unbound", "match"])
def test_thaw_device_expected_uuid_rejects_mismatched_or_unbound_record_before_effects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, record_uuid_mode: str
) -> None:
    """NativeTurboClient.thaw_device(..., expected_uuid=...) verifies record.device_uuid
    inside .freeze.lock before performing any cgroup write or removing the freeze file."""
    from simbox.turbo import FrozenDeviceRecord
    from simbox.turbo import pool as turbo_pool

    paths = SimboxPaths(home=tmp_path / "home")
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    rec_uuid = (
        udid_b
        if record_uuid_mode == "foreign"
        else (None if record_uuid_mode == "unbound" else udid_a)
    )
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    rec = FrozenDeviceRecord(
        device="phone",
        method="cgroup_v2",
        frozen_at="2026-12-14T00:00:00Z",
        cgroup_freeze_file=str(tmp_path / "cg" / "cgroup.freeze"),
        cgroup_dev=10,
        cgroup_ino=20,
        pids=(),
        device_uuid=rec_uuid,
    )
    state_file = paths.native_freeze_dir / "phone.json"
    state_file.write_text(json.dumps(rec.to_dict()), encoding="utf-8")

    writes: list[str] = []
    monkeypatch.setattr(
        turbo_pool,
        "_write_cgroup_freeze_value",
        lambda path, val, **_kw: writes.append(f"{path}:{val}") or (10, 20),
    )
    client = NativeTurboClient(paths=paths)

    if record_uuid_mode == "match":
        res = client.thaw_device("phone", expected_uuid=udid_a)
        assert res["cgroup_unfrozen"] is True
        assert len(writes) == 1
        assert not state_file.exists()
    else:
        with pytest.raises(IphoneBridgeError, match="refusing thaw"):
            client.thaw_device("phone", expected_uuid=udid_a)
        assert writes == []
        assert state_file.exists()
        assert client.last_thaw_left_running is False


@pytest.mark.parametrize("fault", ["empty", "scan_eacces", "read_eacces"])
def test_list_frozen_devices_strict_distinguishes_absent_dir_from_io_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    """list_frozen_devices(strict=True) returns [] when native_freeze_dir is absent, but raises
    IphoneBridgeError on scandir or record-open I/O failures so boot cannot mask active freezes."""
    import errno as errno_mod

    from simbox.turbo import FrozenDeviceRecord

    paths = SimboxPaths(home=tmp_path / "home")
    client = NativeTurboClient(paths=paths)
    if fault == "empty":
        assert client.list_frozen_devices(strict=True) == []
        return

    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    rec = FrozenDeviceRecord(
        device="old",
        method="sigstop",
        frozen_at="2026-12-14T00:00:00Z",
        pids=((42424, 98765),),
        device_uuid="11111111-aaaa-4bbb-8ccc-111111111111",
    )
    rec_path = paths.native_freeze_dir / "old.json"
    rec_path.write_text(json.dumps(rec.to_dict()), encoding="utf-8")

    real_scandir = os.scandir
    real_open = os.open

    def _deny_scan(target: Any) -> Any:
        if not isinstance(target, int) and Path(target) == paths.native_freeze_dir:
            raise PermissionError(errno_mod.EACCES, "simulated scandir denied")
        return real_scandir(target)

    def _deny_open(target: Any, *args: Any, **kwargs: Any) -> Any:
        if not isinstance(target, int) and Path(target) == rec_path:
            raise PermissionError(errno_mod.EACCES, "simulated read denied")
        return real_open(target, *args, **kwargs)

    with monkeypatch.context() as mp:
        if fault == "scan_eacces":
            mp.setattr(os, "scandir", _deny_scan)
        else:
            mp.setattr(os, "open", _deny_open)
        with pytest.raises(IphoneBridgeError):
            client.list_frozen_devices(strict=True)


@pytest.mark.parametrize(
    "case",
    [
        "cgroup_unchanged",
        "cgroup_copied",
        "cgroup_swapped_uuid",
        "cgroup_swapped_target",
        "sigstop_unchanged",
        "sigstop_copied",
        "sigstop_swapped_pid",
        "sigstop_swapped_starttime",
    ],
)
def test_thaw_device_expected_record_guards_unbound_cgroup_and_sigstop_targets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """NativeTurboClient.thaw_device(..., expected_record=...) compares full target identity
    (UUID, cgroup path/dev/ino, and SIGSTOP PID/starttime pairs) inside .freeze.lock before
    performing any cgroup write, signal, or freeze-file unlink."""
    import signal as signal_mod

    from simbox.turbo import FrozenDeviceRecord
    from simbox.turbo import pool as turbo_pool

    paths = SimboxPaths(home=tmp_path / "home")
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    state_file = paths.native_freeze_dir / "phone.json"

    if case.startswith("cgroup_"):
        expected = FrozenDeviceRecord(
            device="phone",
            method="cgroup_v2",
            frozen_at="2026-12-14T00:00:00Z",
            cgroup_freeze_file=str(tmp_path / "cg-a" / "cgroup.freeze"),
            cgroup_dev=10,
            cgroup_ino=20,
            pids=(),
            device_uuid=None,
        )
    else:
        expected = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at="2026-12-14T00:00:00Z",
            cgroup_freeze_file=None,
            pids=((42424, 98765),),
            device_uuid=None,
        )

    doc = expected.to_dict()
    if case == "cgroup_swapped_uuid":
        doc["device_uuid"] = udid_b
    elif case == "cgroup_swapped_target":
        doc["cgroup_freeze_file"] = str(tmp_path / "cg-b" / "cgroup.freeze")
        doc["cgroup_ino"] = 333
    elif case == "sigstop_swapped_pid":
        doc["pids"][0]["pid"] = 42425
    elif case == "sigstop_swapped_starttime":
        doc["pids"][0]["starttime"] = 98766
    state_file.write_text(json.dumps(doc), encoding="utf-8")

    cg_writes: list[str] = []
    pid_calls: list[tuple[int, int]] = []
    monkeypatch.setattr(
        turbo_pool,
        "_write_cgroup_freeze_value",
        lambda path, val, **_kw: cg_writes.append(f"{path}:{val}") or (10, 20),
    )

    def _fake_pidfd(pid: int, _uid: int, st: int, **_kw: Any) -> int:
        pid_calls.append((pid, st))
        return os.open(os.devnull, os.O_RDONLY)

    monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", _fake_pidfd)
    monkeypatch.setattr(signal_mod, "pidfd_send_signal", lambda *_a, **_kw: None, raising=False)

    client = NativeTurboClient(paths=paths)
    expect_ok = case.endswith(("_unchanged", "_copied"))
    if expect_ok:
        res = client.thaw_device("phone", expected_record=expected)
        assert res["device"] == "phone"
        assert not state_file.exists()
        if case.startswith("cgroup_"):
            assert len(cg_writes) == 1
        else:
            assert pid_calls == [(42424, 98765)]
    else:
        with pytest.raises(IphoneBridgeError, match="changed before thaw"):
            client.thaw_device("phone", expected_record=expected)
        assert cg_writes == []
        assert pid_calls == []
        assert state_file.exists()
        assert client.last_thaw_left_running is False


@pytest.mark.parametrize(
    "kind",
    ["truncated", "empty", "invalid_pid", "encoding", "oversized", "vanished", "absent", "valid"],
)
def test_list_frozen_devices_strict_reports_invalid_records_and_skips_vanished(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """CR R62 Inline #7: Strict listing raises IphoneBridgeError naming invalid/oversized/corrupt
    records while skipping files that vanish (ENOENT) between scandir and open."""
    import errno as errno_mod

    from simbox.turbo import FrozenDeviceRecord

    paths = SimboxPaths(home=tmp_path / "home")
    client = NativeTurboClient(paths=paths)
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    if kind == "absent":
        assert client.list_frozen_devices(strict=True) == []
        return

    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    rec = FrozenDeviceRecord(
        device="old",
        method="sigstop",
        frozen_at="2026-12-14T00:00:00Z",
        pids=((42424, 98765),),
        device_uuid=udid_a,
    )
    rec_path = paths.native_freeze_dir / "old.json"
    raw = json.dumps(rec.to_dict()).encode("utf-8")
    payload_by_kind = {
        "truncated": b"{",
        "empty": b"{}",
        "invalid_pid": raw.replace(b"42424", b"0"),
        "encoding": b"\xff",
        "oversized": raw.ljust(131073, b" "),
        "vanished": raw,
        "valid": raw,
    }
    rec_path.write_bytes(payload_by_kind[kind])

    real_open = os.open

    def _vanish_open(target: Any, *args: Any, **kwargs: Any) -> Any:
        if not isinstance(target, int) and Path(target) == rec_path:
            raise FileNotFoundError(errno_mod.ENOENT, "vanished before open")
        return real_open(target, *args, **kwargs)

    with monkeypatch.context() as mp:
        if kind == "vanished":
            mp.setattr(os, "open", _vanish_open)
            assert client.list_frozen_devices(strict=True) == []
            return
        if kind == "valid":
            assert len(client.list_frozen_devices(strict=True)) == 1
            return
        assert client.list_frozen_devices(strict=False) == []
        with pytest.raises(IphoneBridgeError, match=r"old\.json"):
            client.list_frozen_devices(strict=True)


@pytest.mark.parametrize("sibling_mode", ["same_uuid", "foreign_uuid", "manual_recovery"])
def test_thaw_device_reject_duplicate_for_uuid_blocks_in_lock_before_effects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sibling_mode: str
) -> None:
    """NativeTurboClient.thaw_device(..., reject_duplicate_for_uuid=...) rejects duplicate UUID
    sibling records inside .freeze.lock before thaw effects while keeping manual recovery open."""
    from simbox.turbo import FrozenDeviceRecord
    from simbox.turbo import pool as turbo_pool

    paths = SimboxPaths(home=tmp_path / "home")
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    rec_phone = FrozenDeviceRecord(
        device="phone",
        method="cgroup_v2",
        frozen_at="2026-12-14T00:00:00Z",
        cgroup_freeze_file=str(tmp_path / "cg-phone" / "cgroup.freeze"),
        cgroup_dev=10,
        cgroup_ino=20,
        pids=(),
        device_uuid=udid_a,
    )
    rec_old = FrozenDeviceRecord(
        device="old",
        method="cgroup_v2",
        frozen_at="2026-12-14T00:00:00Z",
        cgroup_freeze_file=str(tmp_path / "cg-old" / "cgroup.freeze"),
        cgroup_dev=10,
        cgroup_ino=21,
        pids=(),
        device_uuid=udid_b if sibling_mode == "foreign_uuid" else udid_a,
    )
    phone_file = paths.native_freeze_dir / "phone.json"
    old_file = paths.native_freeze_dir / "old.json"
    phone_file.write_text(json.dumps(rec_phone.to_dict()), encoding="utf-8")
    old_file.write_text(json.dumps(rec_old.to_dict()), encoding="utf-8")

    writes: list[str] = []
    monkeypatch.setattr(
        turbo_pool,
        "_write_cgroup_freeze_value",
        lambda path, val, **_kw: writes.append(f"{path}:{val}") or (10, 20),
    )
    client = NativeTurboClient(paths=paths)
    if sibling_mode == "same_uuid":
        with pytest.raises(IphoneBridgeError, match=r"old\.json"):
            client.thaw_device(
                "phone",
                expected_uuid=udid_a,
                expected_record=rec_phone,
                reject_duplicate_for_uuid=udid_a,
            )
        assert writes == []
        assert phone_file.exists() and old_file.exists()
    elif sibling_mode == "foreign_uuid":
        res = client.thaw_device(
            "phone",
            expected_uuid=udid_a,
            expected_record=rec_phone,
            reject_duplicate_for_uuid=udid_a,
        )
        assert res["cgroup_unfrozen"] is True
        assert len(writes) == 1
        assert not phone_file.exists() and old_file.exists()
    else:
        res = client.thaw_device("phone")
        assert res["cgroup_unfrozen"] is True
        assert len(writes) == 1
        assert not phone_file.exists() and old_file.exists()


def test_round63_strict_freeze_reader_translates_deep_json_recursion_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R63 Inline #2 + T1: Deeply nested JSON (across Python 3.12-3.14) and parser
    RecursionError translate into IphoneBridgeError naming the record file, while preserving
    brackets-in-strings, vanished-file None, and valid-record dict returns."""
    from simbox.turbo import freeze as turbo_freeze
    from simbox.turbo.freeze import read_strict_freeze_json_file

    paths = SimboxPaths(home=tmp_path / "home")
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    deep_file = paths.native_freeze_dir / "old.json"
    deep_file.write_text('{"x":' + "[" * 18000 + "0" + "]" * 18000 + "}", encoding="utf-8")

    with pytest.raises(IphoneBridgeError, match=r"old\.json"):
        read_strict_freeze_json_file(deep_file, max_bytes=65536)

    client = NativeTurboClient(paths=paths)
    with pytest.raises(IphoneBridgeError, match=r"old\.json"):
        client.list_frozen_devices(strict=True)

    # Positive controls: vanished returns None, valid object (incl. deep brackets inside strings)
    # returns dict.
    gone_file = paths.native_freeze_dir / "gone.json"
    assert read_strict_freeze_json_file(gone_file, max_bytes=65536) is None
    valid_file = paths.native_freeze_dir / "valid.json"
    string_brackets = "[" * 100 + "]" * 100
    valid_file.write_text(
        json.dumps({"device": "phone", "note": string_brackets}), encoding="utf-8"
    )
    assert read_strict_freeze_json_file(valid_file, max_bytes=65536) == {
        "device": "phone",
        "note": string_brackets,
    }

    # Deterministic parser RecursionError translation independent of CPython's C stack depth.
    def _raise_recursion(_raw: str) -> object:
        raise RecursionError("simulated parser recursion limit")

    with monkeypatch.context() as mp:
        mp.setattr(turbo_freeze, "_strict_json_loads", _raise_recursion)
        with pytest.raises(IphoneBridgeError, match=r"valid\.json"):
            read_strict_freeze_json_file(valid_file, max_bytes=65536)


@pytest.mark.parametrize(
    ("raw_uuid", "should_accept"),
    [
        (" 11111111-aaaa-4bbb-8ccc-111111111111 ", False),
        ("not-a-uuid", False),
        ("", False),
        ("   ", False),
        (12345, False),
        (None, True),
        ("11111111-AAAA-4BBB-8CCC-111111111111", True),
    ],
)
def test_round63_malformed_device_uuid_rejected_in_strict_listing_and_sibling_scan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    raw_uuid: object,
    should_accept: bool,
) -> None:
    """CR R63 Inline #3: Reject malformed/padded device_uuid claims instead of treating them as
    unbound legacy records in both strict listing and in-lock duplicate sibling checks."""
    from simbox.turbo import FrozenDeviceRecord
    from simbox.turbo import pool as turbo_pool

    paths = SimboxPaths(home=tmp_path / "home")
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    rec_phone = FrozenDeviceRecord(
        device="phone",
        method="cgroup_v2",
        frozen_at="2026-12-14T00:00:00Z",
        cgroup_freeze_file=str(tmp_path / "cg-phone" / "cgroup.freeze"),
        cgroup_dev=10,
        cgroup_ino=20,
        pids=(),
        device_uuid=udid_b,
    )
    old_doc: dict[str, object] = {
        "device": "old",
        "method": "cgroup_v2",
        "frozen_at": "2026-12-14T00:00:00Z",
        "cgroup_freeze_file": str(tmp_path / "cg-old" / "cgroup.freeze"),
        "cgroup_dev": 10,
        "cgroup_ino": 21,
        "pids": [],
    }
    if raw_uuid is not None:
        old_doc["device_uuid"] = raw_uuid
    phone_file = paths.native_freeze_dir / "phone.json"
    old_file = paths.native_freeze_dir / "old.json"
    phone_file.write_text(json.dumps(rec_phone.to_dict()), encoding="utf-8")
    old_file.write_text(json.dumps(old_doc), encoding="utf-8")

    writes: list[str] = []
    monkeypatch.setattr(
        turbo_pool,
        "_write_cgroup_freeze_value",
        lambda path, val, **_kw: writes.append(f"{path}:{val}") or (10, 20),
    )
    client = NativeTurboClient(paths=paths)
    if should_accept:
        listed = client.list_frozen_devices(strict=True)
        assert len(listed) == 2
        old_rec = next(r for r in listed if r.device == "old")
        assert old_rec.device_uuid == (None if raw_uuid is None else udid_a)
        res = client.thaw_device(
            "phone",
            expected_uuid=udid_b,
            expected_record=rec_phone,
            reject_duplicate_for_uuid=udid_b,
        )
        assert res["cgroup_unfrozen"] is True and len(writes) == 1
    else:
        with pytest.raises(IphoneBridgeError, match=r"old\.json"):
            client.list_frozen_devices(strict=True)
        with pytest.raises(IphoneBridgeError, match=r"old\.json"):
            client.thaw_device(
                "phone",
                expected_uuid=udid_b,
                expected_record=rec_phone,
                reject_duplicate_for_uuid=udid_b,
            )
        assert writes == [] and phone_file.exists() and old_file.exists()


@pytest.mark.parametrize(
    ("bad_entry", "should_accept"),
    [
        ({"pid": 11, "starttime": "2"}, False),
        ({"pid": True, "starttime": 2}, False),
        (None, False),
        ({"pid": 11, "starttime": 2}, True),
    ],
)
def test_round63_sigstop_partially_invalid_pids_rejected_before_thaw(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_entry: object,
    should_accept: bool,
) -> None:
    """CR R63 Inline #4: Any invalid PID entry in a SIGSTOP record fails strict validation
    before signals or file deletion, while valid multi-PID records remain thawable."""
    from simbox.turbo import pool as turbo_pool

    paths = SimboxPaths(home=tmp_path / "home")
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    doc = {
        "device": "phone",
        "method": "sigstop",
        "frozen_at": "2026-12-14T00:00:00Z",
        "cgroup_freeze_file": None,
        "pids": [{"pid": 4242, "starttime": 9876}, bad_entry],
        "device_uuid": "11111111-aaaa-4bbb-8ccc-111111111111",
    }
    state_file = paths.native_freeze_dir / "phone.json"
    raw = json.dumps(doc)
    state_file.write_text(raw, encoding="utf-8")

    signals_sent: list[int] = []
    monkeypatch.setattr(
        turbo_pool,
        "_open_verified_pidfd",
        lambda *_a, **_kw: os.open(os.devnull, os.O_RDONLY),
    )
    monkeypatch.setattr(
        signal,
        "pidfd_send_signal",
        lambda _fd, sig: signals_sent.append(int(sig)),
        raising=False,
    )
    client = NativeTurboClient(paths=paths)
    if should_accept:
        listed = client.list_frozen_devices(strict=True)
        assert len(listed) == 1 and len(listed[0].pids) == 2
        res = client.thaw_device("phone")
        assert res["resumed_processes"] == 2
        assert signals_sent == [int(signal.SIGCONT), int(signal.SIGCONT)]
        assert not state_file.exists()
    else:
        with pytest.raises(IphoneBridgeError, match=r"phone\.json"):
            client.list_frozen_devices(strict=True)
        with pytest.raises((OSError, IphoneBridgeError)):
            client.thaw_device("phone")
        assert signals_sent == [] and state_file.read_text(encoding="utf-8") == raw


@pytest.mark.parametrize("method", ["cgroup_v2", "sigstop"])
@pytest.mark.parametrize("writable", [True, False])
def test_round63_thaw_unlink_failure_invalidates_record_or_refreezes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    method: str,
    writable: bool,
) -> None:
    """CR R62 reply 4916754849: When state_file.unlink() fails after thaw, invalidate the record
    in place so it can never certify cooling, or re-freeze if the file is also unwritable."""
    import errno

    from simbox.turbo import FrozenDeviceRecord
    from simbox.turbo import pool as turbo_pool

    paths = SimboxPaths(home=tmp_path / "home")
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    rec = (
        FrozenDeviceRecord(
            device="phone",
            method="cgroup_v2",
            frozen_at="2026-12-14T00:00:00Z",
            cgroup_freeze_file=str(tmp_path / "cg" / "cgroup.freeze"),
            cgroup_dev=10,
            cgroup_ino=20,
            pids=(),
            device_uuid=udid_a,
        )
        if method == "cgroup_v2"
        else FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at="2026-12-14T00:00:00Z",
            pids=((4242, 9876),),
            device_uuid=udid_a,
        )
    )
    state_file = paths.native_freeze_dir / "phone.json"
    state_file.write_text(json.dumps(rec.to_dict()), encoding="utf-8")

    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    effects: list[str] = []
    monkeypatch.setattr(
        turbo_pool,
        "_write_cgroup_freeze_value",
        lambda _p, val, **_kw: effects.append(val) or (10, 20),
    )
    monkeypatch.setattr(
        turbo_pool,
        "_open_verified_pidfd",
        lambda *_a, **_kw: os.open(os.devnull, os.O_RDONLY),
    )
    if method == "sigstop":
        pid_dir = proc_root / "4242"
        pid_dir.mkdir()
        (pid_dir / "cmdline").write_bytes(b"/var/device-a64-phone/simhost\0")
        (pid_dir / "environ").write_bytes(f"SIMULATOR_UDID={udid_a}\0".encode())
        (pid_dir / "status").write_text(f"Uid:\t{os.geteuid()}\n", encoding="utf-8")

        def set_state(state: str) -> None:
            (pid_dir / "stat").write_text(
                f"4242 (sim) {state} " + "0 " * 18 + "9876\n", encoding="utf-8"
            )

        def send_signal(_fd: int, sig: int) -> None:
            assert sig in (signal.SIGCONT, signal.SIGSTOP)
            effects.append("0" if sig == signal.SIGCONT else "1")
            set_state("R" if sig == signal.SIGCONT else "T")

        set_state("T")
        monkeypatch.setattr(signal, "pidfd_send_signal", send_signal, raising=False)
        # Rollback must verify the simulated stop without probing a host PID.
        monkeypatch.setattr(
            turbo_pool,
            "probe_pid_liveness_independent",
            lambda pid: pytest.fail(f"unexpected host liveness probe for {pid}"),
        )
    orig_unlink = Path.unlink

    def _deny_unlink(self_path: Path, *args: object, **kwargs: object) -> None:
        if self_path == state_file:
            raise PermissionError(errno.EACCES, "simulated unlink failure")
        orig_unlink(self_path, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "unlink", _deny_unlink)
    if not writable:
        monkeypatch.setattr(
            turbo_pool,
            "_invalidate_freeze_state_file_in_place",
            lambda *_a, **_kw: (_ for _ in ()).throw(
                PermissionError(errno.EACCES, "simulated unwritable file")
            ),
        )

    client = NativeTurboClient(paths=paths)
    with pytest.raises(IphoneBridgeError):
        client.thaw_device("phone", proc_root=proc_root)

    if writable:
        assert effects == ["0"]
        assert client.last_thaw_left_running is True
        on_disk = json.loads(state_file.read_text(encoding="utf-8"))
        assert on_disk.get("thawed") is True
        assert FrozenDeviceRecord.from_dict(on_disk) is None
        assert client.list_frozen_devices(strict=False) == []
        # CR R64 F5: Well-formed completed-thaw tombstone must not block strict listing or
        # unrelated devices, while direct retry of 'phone' still reports 'already thawed'.
        assert client.list_frozen_devices(strict=True) == []
        with pytest.raises(IphoneBridgeError, match="already thawed"):
            client.thaw_device("phone")
        # Unrelated device 'tablet' can still thaw cleanly under strict sibling scanning.
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        rec_tablet = FrozenDeviceRecord(
            device="tablet",
            method="cgroup_v2",
            frozen_at="2026-12-14T00:00:00Z",
            cgroup_freeze_file=str(tmp_path / "cg-tablet" / "cgroup.freeze"),
            cgroup_dev=11,
            cgroup_ino=21,
            pids=(),
            device_uuid=udid_b,
        )
        tablet_file = paths.native_freeze_dir / "tablet.json"
        tablet_file.write_text(json.dumps(rec_tablet.to_dict()), encoding="utf-8")
        thaw_tablet = client.thaw_device("tablet", reject_duplicate_for_uuid=udid_b)
        assert thaw_tablet["device"] == "tablet" and not tablet_file.exists()
        # Corrupting the marker back to invalid JSON still fails strict listing!
        state_file.write_text("{", encoding="utf-8")
        with pytest.raises(IphoneBridgeError, match=r"phone\.json"):
            client.list_frozen_devices(strict=True)
    else:
        assert effects == ["0", "1"]
        assert client.last_thaw_left_running is False
        reloaded = FrozenDeviceRecord.from_dict(json.loads(state_file.read_text(encoding="utf-8")))
        assert reloaded == rec


@pytest.mark.parametrize("fault", ["none", "marker", "both"])
def test_round64_thaw_invalidation_fsync_distinguishes_durable_uncertain_intact(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fault: str,
) -> None:
    """CR R64 F6: Failed fsync on both marker and repair truncation must not claim confirmed
    invalidation and must not re-freeze against destroyed recovery metadata."""
    import errno

    from simbox.turbo import FrozenDeviceRecord
    from simbox.turbo import pool as turbo_pool
    from simbox.turbo.freeze import thaw_intent_paths

    paths = SimboxPaths(home=tmp_path / "home")
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    rec = FrozenDeviceRecord(
        device="phone",
        method="cgroup_v2",
        frozen_at="2026-12-14T00:00:00Z",
        cgroup_freeze_file=str(tmp_path / "cg" / "cgroup.freeze"),
        cgroup_dev=10,
        cgroup_ino=20,
        pids=(),
        device_uuid=udid_a,
    )
    state_file = paths.native_freeze_dir / "phone.json"
    state_file.write_text(json.dumps(rec.to_dict()), encoding="utf-8")

    writes: list[str] = []
    monkeypatch.setattr(
        turbo_pool,
        "_write_cgroup_freeze_value",
        lambda _p, val, **_kw: writes.append(val) or (10, 20),
    )
    orig_unlink = Path.unlink
    orig_fsync = os.fsync
    state_syncs: list[bool] = []
    state_inode = state_file.stat().st_ino

    def _deny_unlink(self_path: Path, *args: object, **kwargs: object) -> None:
        if self_path == state_file:
            raise PermissionError(errno.EACCES, "unlink unavailable")
        orig_unlink(self_path, *args, **kwargs)  # type: ignore[arg-type]

    def _faulty_fsync(fd: int) -> None:
        is_state_fd = os.fstat(fd).st_ino == state_inode
        if is_state_fd and (fault == "both" or (fault == "marker" and not state_syncs)):
            state_syncs.append(False)
            raise OSError(errno.EIO, "fsync failed")
        if is_state_fd:
            state_syncs.append(True)
        orig_fsync(fd)

    client = NativeTurboClient(paths=paths)
    with monkeypatch.context() as mp:
        mp.setattr(Path, "unlink", _deny_unlink)
        mp.setattr(os, "fsync", _faulty_fsync)
        with pytest.raises(IphoneBridgeError) as exc_info:
            client.thaw_device("phone")

    assert writes == ["0"]  # Never re-freeze after truncation!
    assert client.last_thaw_left_running is True
    assert ("invalidated" in str(exc_info.value)) == any(state_syncs)
    intent_exists = any(p.exists() for p in thaw_intent_paths(paths.native_freeze_dir, "phone"))
    if fault == "both":
        assert state_file.stat().st_size == 0
        assert intent_exists is True
    else:
        assert intent_exists is False


def test_round64_thaw_intent_guards_unrecoverable_thaw_and_freeze_rollback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CR R64 F4 + F6: Write-ahead thaw-intent preserves uncertain thaw state across failed
    cleanup, KeyboardInterrupt, and freeze rollback, and refuses thaw if intent write fails."""
    import errno

    from simbox.turbo import FrozenDeviceRecord
    from simbox.turbo import pool as turbo_pool
    from simbox.turbo.freeze import thaw_intent_paths

    paths = SimboxPaths(home=tmp_path / "home")
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    rec = FrozenDeviceRecord(
        device="phone",
        method="cgroup_v2",
        frozen_at="2026-12-14T00:00:00Z",
        cgroup_freeze_file=str(tmp_path / "cg" / "cgroup.freeze"),
        cgroup_dev=10,
        cgroup_ino=20,
        pids=(),
        device_uuid=udid_a,
    )
    state_file = paths.native_freeze_dir / "phone.json"
    state_file.write_text(json.dumps(rec.to_dict()), encoding="utf-8")

    writes: list[str] = []
    monkeypatch.setattr(
        turbo_pool,
        "_write_cgroup_freeze_value",
        lambda _p, val, **_kw: writes.append(val) or (10, 20),
    )

    client = NativeTurboClient(paths=paths)

    # 1. If thaw-intent cannot be written, refuse BEFORE touching cgroup.freeze.
    with monkeypatch.context() as mp:
        mp.setattr(
            turbo_pool,
            "_atomic_write_intent_file",
            lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno.EROFS, "read-only fs")),
        )
        with pytest.raises(IphoneBridgeError, match="thaw intent"):
            client.thaw_device("phone")
    assert writes == []
    assert client.last_thaw_left_running is False
    assert state_file.exists()

    # 2. KeyboardInterrupt at unlink keeps the thaw-intent on disk; retrying thaw cleans up both.
    orig_unlink = Path.unlink

    def _interrupt_unlink(self_path: Path, *args: object, **kwargs: object) -> None:
        if self_path == state_file:
            raise KeyboardInterrupt("interrupted at unlink")
        orig_unlink(self_path, *args, **kwargs)  # type: ignore[arg-type]

    with monkeypatch.context() as mp:
        mp.setattr(Path, "unlink", _interrupt_unlink)
        with pytest.raises(KeyboardInterrupt):
            client.thaw_device("phone")
    assert writes == ["0"]
    assert client.last_thaw_left_running is True
    assert state_file.exists()
    assert any(p.exists() for p in thaw_intent_paths(paths.native_freeze_dir, "phone"))

    # Recovery retry succeeds and clears both the freeze file and the thaw-intent marker.
    res = client.thaw_device("phone")
    assert res["cgroup_unfrozen"] is True
    assert not state_file.exists()
    assert not any(p.exists() for p in thaw_intent_paths(paths.native_freeze_dir, "phone"))

    # 3. Freeze rollback when post-save UUID probe fails AND rollback unlink/invalidation fails
    # keeps the thaw-intent marker on disk so the surviving record is tainted.
    writes.clear()
    client_rb = NativeTurboClient(
        paths=paths,
        list_devices_fn=lambda: [{"id": udid_a, "name": "phone"}],
    )
    monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
    monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
    monkeypatch.setattr(
        turbo_pool,
        "_find_dedicated_cgroup_freeze_file",
        lambda *_a, **_kw: tmp_path / "cg" / "cgroup.freeze",
    )
    monkeypatch.setattr(
        client_rb, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
    )
    orig_write_json = turbo_pool.atomic_write_json
    write_count = 0

    def _fail_second_save(path: Path, payload: Any) -> None:
        nonlocal write_count
        write_count += 1
        if write_count == 2:
            raise OSError(errno.EIO, "second save failed")
        orig_write_json(path, payload)

    def _deny_unlink_rb(self_path: Path, *args: object, **kwargs: object) -> None:
        if self_path == state_file:
            raise PermissionError(errno.EACCES, "unlink denied during rollback")
        orig_unlink(self_path, *args, **kwargs)  # type: ignore[arg-type]

    with monkeypatch.context() as mp:
        mp.setattr(turbo_pool, "atomic_write_json", _fail_second_save)
        mp.setattr(Path, "unlink", _deny_unlink_rb)
        mp.setattr(
            turbo_pool,
            "_invalidate_freeze_state_file_in_place",
            lambda *_a, **_kw: ("intact", PermissionError(errno.EACCES, "unwritable")),
        )
        with pytest.raises(IphoneBridgeError, match="second save failed"):
            client_rb.freeze_device("phone")
    assert writes == ["1", "0"]
    assert state_file.exists()
    assert any(p.exists() for p in thaw_intent_paths(paths.native_freeze_dir, "phone"))


@pytest.mark.parametrize("method", ["sigstop", "cgroup_v2"])
def test_interrupt_after_resume_retains_recovery_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: str
) -> None:
    from simbox.turbo import FrozenDeviceRecord
    from simbox.turbo import pool as turbo_pool
    from simbox.turbo.freeze import thaw_intent_paths

    paths = SimboxPaths(home=tmp_path / "home")
    paths.native_freeze_dir.mkdir(parents=True, mode=0o700)
    rec = FrozenDeviceRecord(
        device="phone",
        method=method,
        frozen_at="2026-12-14T00:00:00Z",
        cgroup_freeze_file=str(tmp_path / "cg" / "cgroup.freeze")
        if method == "cgroup_v2"
        else None,
        cgroup_dev=10 if method == "cgroup_v2" else None,
        cgroup_ino=20 if method == "cgroup_v2" else None,
        pids=((31415, 42),) if method == "sigstop" else (),
        device_uuid="11111111-aaaa-4bbb-8ccc-111111111111",
    )
    state = paths.native_freeze_dir / "phone.json"
    state.write_text(json.dumps(rec.to_dict()))
    effects: list[str] = []

    def write(_path: Path, value: str, **kwargs: object) -> None:
        effects.append(value)
        raise KeyboardInterrupt

    def send(_fd: int, sig: int) -> None:
        effects.append(signal.Signals(sig).name)
        if sig == signal.SIGCONT:
            raise KeyboardInterrupt
        raise OSError("cannot refreeze")

    monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", write)
    monkeypatch.setattr(
        turbo_pool, "_open_verified_pidfd", lambda *a, **kw: os.open(state, os.O_RDONLY)
    )
    monkeypatch.setattr(signal, "pidfd_send_signal", send, raising=False)
    client = NativeTurboClient(paths=paths)
    with pytest.raises(KeyboardInterrupt) as interrupted:
        client.thaw_device("phone")
    # An interrupted cgroup write can have taken effect before it returned.
    # Only pidfd rollback has a definite outcome in this fixture.
    assert interrupted.value.thaw_left_running is (True if method == "sigstop" else None)
    assert any(path.exists() for path in thaw_intent_paths(paths.native_freeze_dir, "phone"))
    assert state.exists()
    assert effects == (["0"] if method == "cgroup_v2" else ["SIGCONT", "SIGSTOP"])


@pytest.mark.parametrize("fault", ["none", "primary", "file", "directory", "both"])
def test_round65_thaw_intent_requires_durable_file_and_dir_fsync(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fault: str,
) -> None:
    """CR R65 F4d: Thaw intent must durably fsync both file and directory (or fallback dir +
    parent) before unfreezing; failed syncs refuse cgroup resume."""
    import errno
    import stat

    from simbox.turbo import FrozenDeviceRecord
    from simbox.turbo import pool as turbo_pool

    paths = SimboxPaths(home=tmp_path / "home")
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    rec = FrozenDeviceRecord(
        device="phone",
        method="cgroup_v2",
        frozen_at="2026-12-14T00:00:00Z",
        cgroup_freeze_file=str(tmp_path / "cg" / "cgroup.freeze"),
        cgroup_dev=10,
        cgroup_ino=20,
        pids=(),
        device_uuid=udid_a,
    )
    state_file = paths.native_freeze_dir / "phone.json"
    state_file.write_text(json.dumps(rec.to_dict()), encoding="utf-8")

    real_fsync = os.fsync
    seen: list[tuple[str, tuple[int, int], bool]] = []
    at_unfreeze: list[tuple[str, tuple[int, int], bool]] = []
    writes: list[str] = []

    def _faulty_sync(fd: int) -> None:
        st = os.fstat(fd)
        kind = "directory" if stat.S_ISDIR(st.st_mode) else "file"
        dev_ino = (st.st_dev, st.st_ino)
        should_fail = fault in {"both", kind} or (fault == "primary" and not seen)
        seen.append((kind, dev_ino, not should_fail))
        if should_fail:
            raise OSError(errno.EIO, "simulated sync failure")
        real_fsync(fd)

    def _cg_write(_p: Path, val: str, **_kw: object) -> tuple[int, int]:
        writes.append(val)
        at_unfreeze.extend(seen)
        return (10, 20)

    monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", _cg_write)
    client = NativeTurboClient(paths=paths)
    with monkeypatch.context() as mp:
        mp.setattr(os, "fsync", _faulty_sync)
        if fault in {"none", "primary"}:
            client.thaw_device("phone")
        else:
            with pytest.raises(IphoneBridgeError, match="Cannot record thaw intent"):
                client.thaw_device("phone")

    if fault in {"none", "primary"}:
        assert writes == ["0"]
        assert not state_file.exists()
        synced_kinds = {kind for kind, _id, ok in at_unfreeze if ok}
        assert synced_kinds == {"file", "directory"}
        synced_dirs = {dev_ino for kind, dev_ino, ok in at_unfreeze if ok and kind == "directory"}
        if fault == "none":
            freeze_st = paths.native_freeze_dir.stat()
            assert (freeze_st.st_dev, freeze_st.st_ino) in synced_dirs
        else:
            fb_dir = paths.native_freeze_dir.parent / turbo_pool.THAW_INTENT_FALLBACK_DIRNAME
            fb_st = fb_dir.stat()
            parent_st = fb_dir.parent.stat()
            assert (fb_st.st_dev, fb_st.st_ino) in synced_dirs
            assert (parent_st.st_dev, parent_st.st_ino) in synced_dirs
    else:
        assert writes == []
        assert state_file.exists()


@pytest.mark.parametrize("method", ["cgroup_v2", "sigstop_open", "sigstop_signal"])
def test_round65_failed_thaw_retry_preserves_prior_intent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    method: str,
) -> None:
    """CR R65 F4a: A failed retry after an earlier interrupted thaw must preserve the existing
    thaw-intent marker instead of clearing it on pre-effect error."""
    import errno
    import signal as signal_mod
    from unittest.mock import MagicMock

    from simbox.turbo import FrozenDeviceRecord
    from simbox.turbo import pool as turbo_pool
    from simbox.turbo.freeze import thaw_intent_paths

    paths = SimboxPaths(home=tmp_path / "home")
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    if method == "cgroup_v2":
        rec = FrozenDeviceRecord(
            device="phone",
            method="cgroup_v2",
            frozen_at="2026-12-14T00:00:00Z",
            cgroup_freeze_file=str(tmp_path / "cg" / "cgroup.freeze"),
            cgroup_dev=10,
            cgroup_ino=20,
            pids=(),
            device_uuid=udid_a,
        )
    else:
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at="2026-12-14T00:00:00Z",
            pids=((4242, 123),),
            device_uuid=udid_a,
        )
    state_file = paths.native_freeze_dir / "phone.json"
    state_file.write_text(json.dumps(rec.to_dict()), encoding="utf-8")

    monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", lambda *_a, **_kw: (10, 20))
    monkeypatch.setattr(
        turbo_pool, "_open_verified_pidfd", lambda *_a, **_kw: os.open(os.devnull, os.O_RDONLY)
    )
    monkeypatch.setattr(signal_mod, "pidfd_send_signal", lambda *_a, **_kw: None, raising=False)

    orig_unlink = Path.unlink

    def _interrupt_unlink(self_path: Path, *args: object, **kwargs: object) -> None:
        if self_path == state_file:
            raise KeyboardInterrupt("interrupted at unlink")
        orig_unlink(self_path, *args, **kwargs)  # type: ignore[arg-type]

    client = NativeTurboClient(paths=paths)
    with monkeypatch.context() as mp:
        mp.setattr(Path, "unlink", _interrupt_unlink)
        with pytest.raises(KeyboardInterrupt):
            client.thaw_device("phone")
    assert any(p.exists() for p in thaw_intent_paths(paths.native_freeze_dir, "phone"))

    with monkeypatch.context() as mp:
        if method == "cgroup_v2":
            mp.setattr(
                turbo_pool,
                "_write_cgroup_freeze_value",
                MagicMock(side_effect=OSError(errno.EIO, "retry failed before effect")),
            )
        elif method == "sigstop_open":
            mp.setattr(
                turbo_pool,
                "_open_verified_pidfd",
                MagicMock(side_effect=OSError(errno.EIO, "pidfd open failed")),
            )
        else:
            mp.setattr(
                signal_mod,
                "pidfd_send_signal",
                MagicMock(side_effect=OSError(errno.EIO, "sigcont failed")),
                raising=False,
            )
        with pytest.raises((OSError, IphoneBridgeError)):
            client.thaw_device("phone")

    assert state_file.exists()
    assert any(p.exists() for p in thaw_intent_paths(paths.native_freeze_dir, "phone"))


def test_round65_freeze_rollback_refuses_unguarded_resume_on_read_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CR R65 F4c: When freeze fails after publishing the UUID-bearing record and rollback cannot
    read the surviving record to publish a thaw-intent guard, keep the simulator frozen."""
    import errno
    from unittest.mock import MagicMock

    from simbox.turbo import pool as turbo_pool
    from simbox.turbo.freeze import thaw_intent_paths

    paths = SimboxPaths(home=tmp_path / "home")
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    writes: list[str] = []
    client = NativeTurboClient(
        paths=paths,
        list_devices_fn=lambda: [{"name": "phone", "id": udid_a}],
    )
    monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
    monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
    monkeypatch.setattr(
        turbo_pool,
        "_find_dedicated_cgroup_freeze_file",
        lambda *_a, **_kw: paths.home / "cgroup.freeze",
    )
    monkeypatch.setattr(
        turbo_pool,
        "_write_cgroup_freeze_value",
        lambda _p, val, **_kw: writes.append(val) or (10, 20),
    )
    monkeypatch.setattr(
        client, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
    )

    state_file = paths.native_freeze_dir / "phone.json"
    orig_save = turbo_pool.atomic_write_json
    orig_unlink = Path.unlink
    orig_open = os.open

    def _fail_after_uuid_save(path: Path, payload: object) -> None:
        orig_save(path, payload)
        if isinstance(payload, dict) and payload.get("device_uuid") == udid_a:
            raise OSError(errno.EIO, "after publish")

    def _deny_unlink(self_path: Path, *args: object, **kwargs: object) -> None:
        if self_path == state_file:
            raise PermissionError(errno.EACCES, "unlink denied")
        orig_unlink(self_path, *args, **kwargs)  # type: ignore[arg-type]

    def _deny_write(path: object, flags: int, *args: object, **kwargs: object) -> int:
        if path == state_file and (flags & os.O_WRONLY):
            raise PermissionError(errno.EACCES, "write denied")
        return orig_open(path, flags, *args, **kwargs)  # type: ignore[arg-type]

    with monkeypatch.context() as mp:
        mp.setattr(turbo_pool, "atomic_write_json", _fail_after_uuid_save)
        mp.setattr(Path, "unlink", _deny_unlink)
        mp.setattr(os, "open", _deny_write)
        mp.setattr(
            turbo_pool,
            "read_regular_file_bytes_bounded",
            MagicMock(side_effect=OSError(errno.EIO, "temporary read failure")),
        )
        with pytest.raises(IphoneBridgeError, match="after publish"):
            client.freeze_device("phone")

    assert writes == ["1"]  # Kept frozen rather than resuming without a guard!
    assert state_file.exists()
    assert not any(p.exists() for p in thaw_intent_paths(paths.native_freeze_dir, "phone"))


def test_round65_list_frozen_devices_exposes_thaw_recovery_needed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CR R65 F4e: Both strict and ordinary Turbo listings expose unresolved thaw state via
    ``thaw_recovery_needed=True`` and CLI formatting, while successful retry clears both."""
    from unittest.mock import MagicMock

    from simbox.cli.formatting import format_frozen_devices
    from simbox.turbo import pool as turbo_pool

    paths = SimboxPaths(home=tmp_path / "home")
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    client = NativeTurboClient(
        paths=paths,
        list_devices_fn=lambda: [{"name": "phone", "id": udid_a}],
    )
    monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
    monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
    monkeypatch.setattr(
        turbo_pool,
        "_find_dedicated_cgroup_freeze_file",
        lambda *_a, **_kw: paths.home / "cgroup.freeze",
    )
    monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", lambda *_a, **_kw: (10, 20))
    monkeypatch.setattr(
        client, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
    )

    client.freeze_device("phone")
    before = [client.list_frozen_devices(strict=s) for s in (True, False)]
    assert all(len(recs) == 1 and recs[0].thaw_recovery_needed is False for recs in before)
    assert "thaw_recovery_needed" not in before[0][0].to_dict()

    with monkeypatch.context() as mp:
        mp.setattr(Path, "unlink", MagicMock(side_effect=KeyboardInterrupt))
        with pytest.raises(KeyboardInterrupt):
            client.thaw_device("phone")

    after_interrupt = [client.list_frozen_devices(strict=s) for s in (True, False)]
    assert after_interrupt != before
    assert all(len(recs) == 1 and recs[0].thaw_recovery_needed is True for recs in after_interrupt)
    assert after_interrupt[0][0].to_dict()["thaw_recovery_needed"] is True
    assert "[thaw recovery needed]" in format_frozen_devices(after_interrupt[0])

    client.thaw_device("phone")
    assert [client.list_frozen_devices(strict=s) for s in (True, False)] == [[], []]


@pytest.mark.parametrize("mode", ["tombstone", "repair", "arbitrary", "removed"])
def test_round65_repaired_empty_record_allows_sibling_and_rejects_arbitrary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
) -> None:
    """CR R65 F5b: Durable repair completion evidence lets an empty truncated record pass
    strict listings and sibling guarded thaws without accepting arbitrary empty files."""
    import errno

    from simbox.turbo import FrozenDeviceRecord
    from simbox.turbo import pool as turbo_pool
    from simbox.turbo.freeze import thaw_intent_paths

    paths = SimboxPaths(home=tmp_path / "home")
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    client = NativeTurboClient(
        paths=paths,
        list_devices_fn=lambda: [{"name": "phone", "id": udid_a}],
    )
    monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
    monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
    monkeypatch.setattr(
        turbo_pool,
        "_find_dedicated_cgroup_freeze_file",
        lambda *_a, **_kw: paths.home / "cgroup.freeze",
    )
    monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", lambda *_a, **_kw: (10, 20))
    monkeypatch.setattr(
        client, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
    )

    client.freeze_device("phone")
    phone_file = paths.native_freeze_dir / "phone.json"
    orig_fsync = os.fsync
    orig_unlink = Path.unlink
    state_syncs: list[int] = []

    def _deny_unlink(self_path: Path, *args: object, **kwargs: object) -> None:
        if self_path == phone_file:
            raise PermissionError(errno.EACCES, "denied")
        orig_unlink(self_path, *args, **kwargs)  # type: ignore[arg-type]

    def _sync(fd: int) -> None:
        if phone_file.exists() and os.fstat(fd).st_ino == phone_file.stat().st_ino:
            state_syncs.append(1)
            if mode == "repair" and len(state_syncs) == 1:
                raise OSError(errno.EIO, "first sync failed")
        orig_fsync(fd)

    with monkeypatch.context() as mp:
        mp.setattr(os, "fsync", _sync)
        mp.setattr(Path, "unlink", _deny_unlink)
        with pytest.raises((OSError, IphoneBridgeError)):
            client.thaw_device("phone")

    assert not any(p.exists() for p in thaw_intent_paths(paths.native_freeze_dir, "phone"))
    if mode == "removed":
        phone_file.unlink()
    elif mode == "arbitrary":
        phone_file.write_bytes(b"")

    tablet_rec = FrozenDeviceRecord(
        device="tablet",
        method="sigstop",
        frozen_at="2026-12-14T00:00:00Z",
        pids=((5252, 456),),
        device_uuid=udid_b,
    )
    (paths.native_freeze_dir / "tablet.json").write_text(
        json.dumps(tablet_rec.to_dict()), encoding="utf-8"
    )
    monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", lambda *_a, **_kw: None)

    if mode == "arbitrary":
        with pytest.raises(IphoneBridgeError, match=r"phone\.json"):
            client.list_frozen_devices(strict=True)
        with pytest.raises(IphoneBridgeError, match=r"phone\.json"):
            client.thaw_device("tablet", expected_uuid=udid_b, reject_duplicate_for_uuid=udid_b)
    else:
        listed = client.list_frozen_devices(strict=True)
        assert [r.device for r in listed] == ["tablet"]
        thawed = client.thaw_device(
            "tablet", expected_uuid=udid_b, reject_duplicate_for_uuid=udid_b
        )
        assert thawed["device"] == "tablet"
        if mode in {"tombstone", "repair"}:
            with pytest.raises(IphoneBridgeError, match="already thawed"):
                client.thaw_device("phone")


@pytest.mark.parametrize("mode", ["denied", "recovers", "primary_ok"])
def test_round66_fallback_parent_sync_required_on_every_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """CR R66 F4d: Retry after failed fallback-parent fsync must still sync fallback.parent."""
    import errno

    from simbox.turbo import FrozenDeviceRecord
    from simbox.turbo import pool as turbo_pool
    from simbox.turbo.freeze import thaw_intent_paths

    paths = SimboxPaths(home=tmp_path / "home")
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    rec = FrozenDeviceRecord(
        device="phone",
        method="cgroup_v2",
        frozen_at="2026-12-14T00:00:00Z",
        cgroup_freeze_file=str(tmp_path / "cg" / "cgroup.freeze"),
        cgroup_dev=10,
        cgroup_ino=20,
        pids=(),
        device_uuid=udid_a,
    )
    (paths.native_freeze_dir / "phone.json").write_text(json.dumps(rec.to_dict()), encoding="utf-8")
    writes: list[str] = []
    monkeypatch.setattr(
        turbo_pool,
        "_write_cgroup_freeze_value",
        lambda _p, val, **_kw: writes.append(val) or (10, 20),
    )

    primary, fallback = thaw_intent_paths(paths.native_freeze_dir, "phone")
    real_sync = turbo_pool.fsync_dir_strict
    seen: list[str] = []

    def _check_sync(path: Path) -> None:
        seen.append(path.name)
        if path == primary.parent and mode != "primary_ok":
            raise OSError(errno.EIO, "primary unavailable")
        if path == fallback.parent.parent and (mode == "denied" or seen.count(path.name) == 1):
            raise OSError(errno.EIO, "fallback parent unavailable")
        real_sync(path)

    monkeypatch.setattr(turbo_pool, "fsync_dir_strict", _check_sync)
    client = NativeTurboClient(paths=paths)
    for _ in range(2):
        try:
            client.thaw_device("phone")
        except IphoneBridgeError:
            continue
        break

    if mode == "denied":
        assert writes == []
    else:
        assert writes == ["0"]
        if mode == "recovers":
            assert seen.count(fallback.parent.parent.name) == 2


def test_round66_retry_dir_sync_failure_preserves_existing_intent_and_copy_keeps_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R66 F4a/F4b: Failed directory fsync on retry must not unlink an existing thaw intent,
    and completing thaw while an identical sibling copy remains must keep the thaw intent."""
    import errno
    import stat

    from simbox.turbo import FrozenDeviceRecord
    from simbox.turbo import pool as turbo_pool
    from simbox.turbo.freeze import thaw_intent_paths

    paths = SimboxPaths(home=tmp_path / "home")
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    rec = FrozenDeviceRecord(
        device="phone",
        method="cgroup_v2",
        frozen_at="2026-12-14T00:00:00Z",
        cgroup_freeze_file=str(tmp_path / "cg" / "cgroup.freeze"),
        cgroup_dev=10,
        cgroup_ino=20,
        pids=(),
        device_uuid=udid_a,
    )
    state_file = paths.native_freeze_dir / "phone.json"
    state_file.write_text(json.dumps(rec.to_dict()), encoding="utf-8")
    monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", lambda *_a, **_kw: (10, 20))

    orig_unlink = Path.unlink

    def _interrupt_unlink(self_path: Path, *args: object, **kwargs: object) -> None:
        if self_path == state_file:
            raise KeyboardInterrupt("interrupted")
        orig_unlink(self_path, *args, **kwargs)  # type: ignore[arg-type]

    client = NativeTurboClient(paths=paths)
    with monkeypatch.context() as mp:
        mp.setattr(Path, "unlink", _interrupt_unlink)
        with pytest.raises(KeyboardInterrupt):
            client.thaw_device("phone")
    primary, _fallback = thaw_intent_paths(paths.native_freeze_dir, "phone")
    assert primary.exists()

    real_fsync = os.fsync

    def _fail_dir_sync(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, "dir sync failed")
        real_fsync(fd)

    with monkeypatch.context() as mp:
        mp.setattr(os, "fsync", _fail_dir_sync)
        with pytest.raises(IphoneBridgeError):
            client.thaw_device("phone")
    assert primary.exists()

    # Copy surviving sibling: completing thaw unlinks phone.json but retains the intent for backup.
    backup_file = paths.native_freeze_dir / "backup.json"
    backup_file.write_bytes(state_file.read_bytes())
    client.thaw_device("phone")
    assert not state_file.exists()
    assert backup_file.exists()
    assert primary.exists()
    listed = client.list_frozen_devices(strict=True)
    assert len(listed) == 1 and listed[0].thaw_recovery_needed is True


@pytest.mark.parametrize("mode", ["direct", "rollback"])
@pytest.mark.parametrize("fault", [True, False])
def test_round66_post_unlink_dir_sync_required_before_clearing_intent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, fault: bool
) -> None:
    """CR R66 F4g: Both direct thaw and freeze rollback must durably fsync the freeze directory
    after unlinking the state file before removing the thaw-intent guard."""
    import errno

    from simbox.turbo import pool as turbo_pool
    from simbox.turbo.freeze import thaw_intent_paths

    paths = SimboxPaths(home=tmp_path / "home")
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    client = NativeTurboClient(
        paths=paths,
        list_devices_fn=lambda: [{"name": "phone", "id": udid_a}],
    )
    monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
    monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
    monkeypatch.setattr(
        turbo_pool,
        "_find_dedicated_cgroup_freeze_file",
        lambda *_a, **_kw: paths.home / "cgroup.freeze",
    )
    monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", lambda *_a, **_kw: (10, 20))
    monkeypatch.setattr(
        client, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
    )

    state_file = paths.native_freeze_dir / "phone.json"
    primary, fallback = thaw_intent_paths(paths.native_freeze_dir, "phone")
    if mode == "direct":
        client.freeze_device("phone")

    orig_publish = turbo_pool._atomic_write_intent_file
    orig_save = turbo_pool.atomic_write_json
    orig_sync = os.fsync
    failed_syncs: list[Path] = []

    def _force_fallback(path: Path, payload: object) -> None:
        if path == primary:
            raise OSError(errno.EIO, "primary unavailable")
        orig_publish(path, payload)  # type: ignore[arg-type]

    def _fail_after_save(path: Path, payload: dict[str, object]) -> None:
        orig_save(path, payload)
        if payload.get("device_uuid") == udid_a:
            raise OSError(errno.EIO, "post-save failure")

    freeze_st = paths.native_freeze_dir.stat() if paths.native_freeze_dir.exists() else None

    def _fail_post_unlink_sync(fd: int) -> None:
        nonlocal freeze_st
        if freeze_st is None and paths.native_freeze_dir.exists():
            freeze_st = paths.native_freeze_dir.stat()
        st = os.fstat(fd)
        if (
            freeze_st is not None
            and (st.st_dev, st.st_ino) == (freeze_st.st_dev, freeze_st.st_ino)
            and not state_file.exists()
            and fallback.exists()
            and fault
        ):
            failed_syncs.append(paths.native_freeze_dir)
            raise OSError(errno.EIO, "post-unlink dir sync failed")
        orig_sync(fd)

    monkeypatch.setattr(turbo_pool, "_atomic_write_intent_file", _force_fallback)
    monkeypatch.setattr(turbo_pool, "atomic_write_json", _fail_after_save)
    monkeypatch.setattr(os, "fsync", _fail_post_unlink_sync)

    err: str | None = None
    try:
        if mode == "direct":
            client.thaw_device("phone")
        else:
            client.freeze_device("phone")
    except (OSError, IphoneBridgeError) as exc:
        err = str(exc)

    assert bool(failed_syncs) is fault
    assert fallback.exists() is fault
    if mode == "direct":
        assert bool(err) is fault


@pytest.mark.parametrize("mode", ["fallback_lstat_eio", "digest_single_read"])
def test_round66_listing_fails_closed_on_fallback_stat_and_uses_single_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """CR R66 F4e: Listing marks thaw_recovery_needed=True on fallback-dir lstat EIO and hashes
    legacy digest-only thaw intents from the same single read without reopening the freeze file."""
    import errno

    from simbox.turbo import FrozenDeviceRecord
    from simbox.turbo import pool as turbo_pool
    from simbox.turbo.freeze import thaw_intent_paths

    paths = SimboxPaths(home=tmp_path / "home")
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    rec = FrozenDeviceRecord(
        device="phone",
        method="cgroup_v2",
        frozen_at="2026-12-14T00:00:00Z",
        cgroup_freeze_file=str(tmp_path / "cg" / "cgroup.freeze"),
        cgroup_dev=10,
        cgroup_ino=20,
        pids=(),
        device_uuid=udid_a,
    )
    state_file = paths.native_freeze_dir / "phone.json"
    state_file.write_text(json.dumps(rec.to_dict()), encoding="utf-8")
    monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", lambda *_a, **_kw: (10, 20))

    primary, fallback = thaw_intent_paths(paths.native_freeze_dir, "phone")
    orig_unlink = Path.unlink
    orig_publish = turbo_pool._atomic_write_intent_file

    def _interrupt_unlink(self_path: Path, *args: object, **kwargs: object) -> None:
        if self_path == state_file:
            raise KeyboardInterrupt("interrupted")
        orig_unlink(self_path, *args, **kwargs)  # type: ignore[arg-type]

    client = NativeTurboClient(paths=paths)
    with monkeypatch.context() as mp:
        if mode == "fallback_lstat_eio":
            mp.setattr(
                turbo_pool,
                "_atomic_write_intent_file",
                lambda p, payload: (
                    (_ for _ in ()).throw(OSError(errno.EIO, "primary"))
                    if p == primary
                    else orig_publish(p, payload)
                ),
            )
        mp.setattr(Path, "unlink", _interrupt_unlink)
        with pytest.raises(KeyboardInterrupt):
            client.thaw_device("phone")

    if mode == "fallback_lstat_eio":
        assert fallback.exists()
        orig_lstat = os.lstat

        def _fail_fb_lstat(path: object, *args: object, **kwargs: object) -> os.stat_result:
            if path == fallback.parent:
                raise OSError(errno.EIO, "lstat failed")
            return orig_lstat(path, *args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(os, "lstat", _fail_fb_lstat)
    else:
        assert primary.exists()
        intent_doc = json.loads(primary.read_text(encoding="utf-8"))
        intent_doc.pop("record_fingerprint", None)
        primary.write_text(json.dumps(intent_doc), encoding="utf-8")

    opened_state_reads: list[str] = []
    if mode == "digest_single_read":
        orig_open = os.open

        def _count_state_opens(path: object, flags: int, *args: object, **kwargs: object) -> int:
            if str(path) == str(state_file) and not (flags & (os.O_WRONLY | os.O_RDWR)):
                opened_state_reads.append(str(path))
            return orig_open(path, flags, *args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(os, "open", _count_state_opens)

    for strict in (False, True):
        before_opens = len(opened_state_reads)
        listed = client.list_frozen_devices(strict=strict)
        assert len(listed) == 1 and listed[0].thaw_recovery_needed is True
        if mode == "digest_single_read":
            assert len(opened_state_reads) - before_opens == 1


@pytest.mark.parametrize(
    "mode", ["replacement", "same", "fresh_cycle", "none", "old_digest", "corrupt_other"]
)
def test_round67_retained_thaw_guard_survives_name_reuse_and_digest_rename(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """CR R67 #6 & F4b: Retained thaw guards survive replacement/same-name freezes and fresh
    thaw cycles while a guarded copy remains, digest-only intents still taint renamed records,
    and corrupt intents with a replacement at the original basename still taint moved copies."""
    from dataclasses import replace

    from simbox.native import X86SimDevice
    from simbox.turbo import pool as turbo_pool
    from simbox.turbo.freeze import FrozenDeviceRecord, thaw_intent_paths

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    paths = SimboxPaths(home=tmp_path / "box")
    dev_a = X86SimDevice(
        name="phone",
        id=udid_a,
        model="iPhone 18 Pro",
        os_version="iOS 27.2",
        state="Running",
        installed=True,
        home=True,
        responsive=True,
        hung=False,
        memory_mb=512.0,
        gpu_memory_mb=64.0,
        cpu_pct=0.0,
        processes=1,
        uptime_ms=10,
        path="/fake",
    )
    live_inventory: list[X86SimDevice] = [dev_a]
    ps_udid = [udid_a]
    client = NativeTurboClient(paths=paths, list_devices_fn=lambda: list(live_inventory))
    monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
    monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
    monkeypatch.setattr(
        turbo_pool,
        "_find_dedicated_cgroup_freeze_file",
        lambda *_a, **_kw: paths.home / "cgroup.freeze",
    )
    monkeypatch.setattr(
        client, "ps", lambda *_a, **_kw: {"udid": ps_udid[0], "processes": [{"linux_pid": 4242}]}
    )
    monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", lambda *_a, **_kw: (10, 20))

    assert client.freeze_device("phone").device_uuid == udid_a
    state_file = paths.native_freeze_dir / "phone.json"
    backup_file = paths.native_freeze_dir / "backup.json"
    marker = thaw_intent_paths(paths.native_freeze_dir, "phone")[0]

    if mode in {"old_digest", "corrupt_other"}:
        orig_unlink = Path.unlink

        def _interrupt(self_path: Path, *args: object, **kwargs: object) -> None:
            if self_path == state_file:
                raise KeyboardInterrupt("interrupted")
            orig_unlink(self_path, *args, **kwargs)  # type: ignore[arg-type]

        with monkeypatch.context() as mp:
            mp.setattr(Path, "unlink", _interrupt)
            with pytest.raises(KeyboardInterrupt):
                client.thaw_device("phone")
        state_file.rename(backup_file)
        if mode == "old_digest":
            doc = json.loads(marker.read_text(encoding="utf-8"))
            doc.pop("record_fingerprint", None)
            marker.write_text(json.dumps(doc), encoding="utf-8")
        else:
            marker.write_text("{", encoding="utf-8")
            rec_b = FrozenDeviceRecord(
                device="phone",
                method="sigstop",
                frozen_at="2026-12-14T00:00:01Z",
                pids=((9999, 123),),
                device_uuid=udid_b,
            )
            state_file.write_text(json.dumps(rec_b.to_dict()), encoding="utf-8")
    else:
        if mode != "none":
            backup_file.write_bytes(state_file.read_bytes())
        client.thaw_device("phone")
        assert marker.exists() is (mode != "none")
        if mode in {"replacement", "none"}:
            live_inventory[:] = [replace(dev_a, id=udid_b), replace(dev_a, name="old")]
            ps_udid[0] = udid_b
        fresh = client.freeze_device("phone")
        assert fresh.device_uuid == (udid_b if mode in {"replacement", "none"} else udid_a)
        if mode == "fresh_cycle":
            client.thaw_device("phone")

    for strict in (False, True):
        rows = [
            (r.device_uuid, r.thaw_recovery_needed)
            for r in client.list_frozen_devices(strict=strict)
        ]
        if mode == "none":
            assert rows == [(udid_b, False)]
        elif mode == "replacement":
            assert (udid_a, True) in rows and (udid_b, False) in rows
        elif mode == "same":
            assert (udid_a, True) in rows and (udid_a, False) in rows
        else:
            assert (udid_a, True) in rows


@pytest.mark.parametrize(
    "mode", ["fail_first", "no_resume", "probe_fail_no_resume", "resolver_conflict"]
)
def test_round68_turbo_resolver_conflict_and_rollback_preserves_older_generation_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """CR R68 #14 & #15: Turbo UUID probing preserves shared resolver conflict rejections without
    restoring explicit IDs, and freeze rollback preserves surviving older-generation thaw guards
    on both unsaved first-write failures and zero-resume cgroup rollback failures."""
    import errno as _errno
    from dataclasses import replace

    from simbox.errors import IphoneBridgeError
    from simbox.native.models import X86SimDevice
    from simbox.turbo import pool as turbo_pool
    from simbox.turbo.client import NativeTurboClient
    from simbox.turbo.freeze import thaw_intent_paths

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    paths = SimboxPaths(home=tmp_path / "home")
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    folder = tmp_path / "device-a64-alpha"
    folder.mkdir()
    (folder / "data").mkdir()
    (folder / "sim.env").write_text(
        f"SIMULATOR_UDID={udid_b if mode == 'resolver_conflict' else udid_a}\n",
        encoding="utf-8",
    )
    dev_a = X86SimDevice(
        id=udid_a,
        name="phone",
        model="iPhone 18 Pro",
        os_version="27.2",
        installed=True,
        state="Running",
        home=True,
        responsive=True,
        hung=False,
        memory_mb=100.0,
        gpu_memory_mb=10.0,
        cpu_pct=1.0,
        processes=5,
        uptime_ms=1000,
        path=str(folder),
    )
    live_inventory: list[X86SimDevice] = [dev_a]
    client = NativeTurboClient(paths=paths, list_devices_fn=lambda: list(live_inventory))
    monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
    monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
    cg_file = tmp_path / "cgroup.freeze"
    cg_file.write_text("0\n", encoding="utf-8")
    monkeypatch.setattr(
        turbo_pool, "_find_dedicated_cgroup_freeze_file", lambda *_a, **_kw: cg_file
    )
    write_calls: list[str] = []

    def _cg_write(path: Path, val: str, **_kw: object) -> tuple[int, int]:
        write_calls.append(val)
        if mode in {"no_resume", "probe_fail_no_resume"} and val == "0" and len(write_calls) > 2:
            raise IphoneBridgeError("cgroup unfreeze failed")
        return (10, 20)

    monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", _cg_write)

    if mode == "resolver_conflict":
        monkeypatch.setattr(client, "ps", lambda *_a, **_kw: {"processes": [{"linux_pid": 4242}]})
        frozen = client.freeze_device("phone")
        assert frozen.device_uuid is None
        return

    ps_uid = [udid_a]
    monkeypatch.setattr(
        client,
        "ps",
        lambda *_a, **_kw: {"udid": ps_uid[0], "processes": [{"linux_pid": 4242}]},
    )
    client.freeze_device("phone")
    state_file = paths.native_freeze_dir / "phone.json"
    state_file.with_name("old.json").write_bytes(state_file.read_bytes())
    client.thaw_device("phone")
    marker = thaw_intent_paths(state_file.parent, "phone")[0]
    assert marker.exists()

    # Reuse name "phone" for simulator B and trigger rollback failure.
    live_inventory[:] = [
        replace(dev_a, id=udid_b, path="/nonexistent-mock"),
        replace(dev_a, name="other"),
    ]
    ps_uid[0] = udid_b
    orig_write = turbo_pool.atomic_write_json
    if mode in {"fail_first", "no_resume"}:

        def _fail_first(path: Path, *args: Any, **kwargs: Any) -> Any:
            if path == state_file:
                raise OSError(_errno.EIO, "disk fault")
            return orig_write(path, *args, **kwargs)

        monkeypatch.setattr(turbo_pool, "atomic_write_json", _fail_first)
    else:
        orig_probe = client._probe_device_uuid

        def _fail_second_probe(*args: Any, **kwargs: Any) -> str | None:
            if state_file.exists():
                raise OSError(_errno.EIO, "probe failed")
            return orig_probe(*args, **kwargs)

        monkeypatch.setattr(client, "_probe_device_uuid", _fail_second_probe)

    with pytest.raises(IphoneBridgeError):
        client.freeze_device("phone")

    assert write_calls == ["1", "0", "1", "0"]
    assert marker.exists()
    rows = [
        (r.device_uuid, r.thaw_recovery_needed) for r in client.list_frozen_devices(strict=True)
    ]
    assert (udid_a, True) in rows


@pytest.mark.parametrize(
    "fault_target", ["status", "stat", "fdinfo", "hidepid", "healthy", "gone", "reused"]
)
def test_round69_duplicate_uuid_blocks_enrichment_and_proc_io_errors_preserve_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault_target: str
) -> None:
    """CR R69 PRRT_kwDOWLcHvc7EE_FX & Body ff0b092c:
    - Duplicate UUID across multiple inventory rows refuses freeze-record UUID binding.
    - Indeterminate /proc I/O errors (EMFILE/EIO) during pidfd verification surface
      IphoneBridgeError, emit zero SIGCONT signals, and retain phone.json; gone/reused PIDs
      still skip cleanly."""
    import errno as _errno
    import signal as _signal
    from dataclasses import replace

    from simbox.native.models import X86SimDevice
    from simbox.turbo import freeze as turbo_freeze
    from simbox.turbo import pool as turbo_pool
    from simbox.turbo.freeze import FrozenDeviceRecord

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    paths = SimboxPaths(home=tmp_path / f"box-{fault_target}")

    # 1. Duplicate UUID ownership in inventory blocks freeze-record UUID enrichment.
    if fault_target == "healthy":
        dev_phone = X86SimDevice(
            id=udid_a,
            name="phone",
            model="iPhone 18 Pro",
            os_version="27.2",
            installed=True,
            state="Running",
            home=True,
            responsive=True,
            hung=False,
            memory_mb=100.0,
            gpu_memory_mb=10.0,
            cpu_pct=1.0,
            processes=5,
            uptime_ms=1000,
            path="",
        )
        dup_client = NativeTurboClient(
            paths=paths,
            list_devices_fn=lambda: [dev_phone, replace(dev_phone, name="tablet")],
        )
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
        cg_dup = tmp_path / "cgroup.freeze"
        cg_dup.write_text("0\n", encoding="utf-8")
        monkeypatch.setattr(
            turbo_pool, "_find_dedicated_cgroup_freeze_file", lambda *_a, **_kw: cg_dup
        )
        monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", lambda *_a, **_kw: (10, 20))
        monkeypatch.setattr(
            dup_client, "ps", lambda *_a, **_kw: {"processes": [{"linux_pid": 4242}]}
        )
        rec_dup = dup_client.freeze_device("phone")
        assert rec_dup.device_uuid is None
        (paths.native_freeze_dir / "phone.json").unlink()

    # 2. /proc I/O errors during pidfd verification propagate and retain phone.json.
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    state_file = paths.native_freeze_dir / "phone.json"
    rec = FrozenDeviceRecord(
        device="phone",
        method="sigstop",
        frozen_at="2026-12-14T00:00:00Z",
        pids=((4242, 777),),
        device_uuid=udid_a,
    )
    state_file.write_text(json.dumps(rec.to_dict()), encoding="utf-8")

    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)
    fake_proc = tmp_path / "proc"
    pid_dir = fake_proc / "4242"
    fdinfo_dir = fake_proc / "self" / "fdinfo"
    pid_dir.mkdir(parents=True)
    fdinfo_dir.mkdir(parents=True)
    my_uid = os.getuid()
    (pid_dir / "status").write_text(
        f"Uid:\t{my_uid}\t{my_uid}\t{my_uid}\t{my_uid}\n", encoding="utf-8"
    )
    stat_start = 999 if fault_target == "reused" else 777
    (pid_dir / "stat").write_text(
        f"4242 (sim) T 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 {stat_start} 0\n", encoding="utf-8"
    )
    if fault_target in {"gone", "hidepid"}:
        (pid_dir / "status").unlink()
        (pid_dir / "stat").unlink()

    orig_open = turbo_freeze.os.open

    def _fake_pidfd_open(pid: int, flags: int = 0) -> int:
        del flags
        fd = orig_open(os.devnull, os.O_RDONLY)
        pid_line = "Pid:\t-1\n" if fault_target == "gone" else f"Pid:\t{pid}\n"
        (fdinfo_dir / str(fd)).write_text(pid_line, encoding="utf-8")
        return fd

    monkeypatch.setattr(turbo_freeze, "_PROC_ROOT", fake_proc)
    monkeypatch.setattr(turbo_freeze.os, "pidfd_open", _fake_pidfd_open, raising=False)

    def _faulting_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        s = str(path)
        if fault_target == "status" and s.endswith("/status"):
            raise OSError(_errno.EMFILE, "too many open files")
        if fault_target == "stat" and s.endswith("/stat"):
            raise OSError(_errno.EMFILE, "too many open files")
        if fault_target == "fdinfo" and "/fdinfo/" in s:
            raise OSError(_errno.EMFILE, "too many open files")
        return orig_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(turbo_freeze.os, "open", _faulting_open)
    signals_sent: list[tuple[int, int]] = []
    monkeypatch.setattr(
        _signal,
        "pidfd_send_signal",
        lambda fd, sig, *_a: signals_sent.append((fd, int(sig))),
        raising=False,
    )

    client = NativeTurboClient(paths=paths, list_devices_fn=lambda: [])
    if fault_target in {"status", "stat", "fdinfo", "hidepid"}:
        with pytest.raises(IphoneBridgeError):
            client.thaw_device("phone")
        assert signals_sent == []
        assert state_file.exists()
    else:
        res = client.thaw_device("phone")
        if fault_target == "healthy":
            assert len(signals_sent) == 1
            assert res["resumed_processes"] == 1
        else:
            assert signals_sent == []
            assert res["resumed_processes"] == 0


def test_round70_early_sigstop_rollback_failure_saves_uuid_free_recovery_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R70 f03eb2a8: if early SIGSTOP rollback fails to resume an already-stopped process,
    persist a UUID-free recovery record so later thaw/reconciliation still sees the stopped PID."""
    import errno as _errno
    import signal as _signal

    from simbox.turbo import pool as turbo_pool

    paths = SimboxPaths(home=tmp_path / "home")
    monkeypatch.setattr(
        turbo_pool,
        "_discover_device_pids",
        lambda _name, **_kw: [(4242, 777), (4243, 888)],
    )
    fd_to_pid: dict[int, int] = {}

    def _fake_open_pidfd(pid: int, _uid: int, _st: int, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        fd_to_pid[fd] = pid
        return fd

    monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", _fake_open_pidfd)

    def _send_sig(fd: int, sig: int, *_a: Any) -> None:
        pid = fd_to_pid[fd]
        if pid == 4242 and sig == _signal.SIGSTOP:
            return
        if pid == 4243 and sig == _signal.SIGSTOP:
            raise PermissionError(_errno.EPERM, "stop denied")
        if pid == 4242 and sig == _signal.SIGCONT:
            raise PermissionError(_errno.EPERM, "rollback cont denied")

    monkeypatch.setattr(_signal, "pidfd_send_signal", _send_sig, raising=False)
    client = NativeTurboClient(paths=paths, list_devices_fn=lambda: [])
    monkeypatch.setattr(client, "ps", lambda *_a, **_kw: {})
    with pytest.raises(IphoneBridgeError):
        client.freeze_device("phone", exclusive_cgroup=False)
    rec_path = paths.native_freeze_dir / "phone.json"
    assert rec_path.exists()
    saved = json.loads(rec_path.read_text(encoding="utf-8"))
    assert saved.get("device_uuid") is None
    assert saved["pids"] == [{"pid": 4242, "starttime": 777}]


@pytest.mark.parametrize(
    "case",
    [
        "empty_status",
        "malformed_stat",
        "truncated_status",
        "no_pid_fdinfo",
        "pidfd_enoent",
        "confirmed_reaped",
        "confirmed_reused",
    ],
)
def test_round70_procfs_inconclusive_reads_fail_closed_and_preserve_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """R70 F5: malformed, truncated, or disappearing procfs/fdinfo reads during pidfd thaw
    fail closed without deleting the freeze record, while confirmed reaped/reused exits cleanly."""
    import signal as _signal

    from simbox.turbo import freeze as turbo_freeze
    from simbox.turbo.freeze import FrozenDeviceRecord

    paths = SimboxPaths(home=tmp_path / "home")
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True)
    state_file = paths.native_freeze_dir / "phone.json"
    rec = FrozenDeviceRecord(
        device="phone",
        method="sigstop",
        frozen_at="2026-12-14T00:00:00Z",
        pids=((4242, 777),),
        device_uuid="11111111-aaaa-4bbb-8ccc-111111111111",
    )
    state_file.write_text(json.dumps(rec.to_dict()), encoding="utf-8")

    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)
    fake_proc = tmp_path / "proc"
    pid_dir = fake_proc / "4242"
    fdinfo_dir = fake_proc / "self" / "fdinfo"
    pid_dir.mkdir(parents=True)
    fdinfo_dir.mkdir(parents=True)
    my_uid = os.getuid()
    status_text = f"Uid:\t{my_uid}\t{my_uid}\t{my_uid}\t{my_uid}\n"
    stat_start = 999 if case == "confirmed_reused" else 777
    stat_text = f"4242 (sim) T 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 {stat_start} 0\n"
    if case == "empty_status":
        status_text = ""
    elif case == "malformed_stat":
        stat_text = "4242 (sim) T 1 2\n"
    elif case == "truncated_status":
        status_text = "x" * 70000
    (pid_dir / "status").write_text(status_text, encoding="utf-8")
    (pid_dir / "stat").write_text(stat_text, encoding="utf-8")

    orig_open = turbo_freeze.os.open

    def _fake_pidfd_open(pid: int, flags: int = 0) -> int:
        del flags
        fd = orig_open(os.devnull, os.O_RDONLY)
        if case == "no_pid_fdinfo":
            (fdinfo_dir / str(fd)).write_text("pos:\t0\n", encoding="utf-8")
        elif case == "confirmed_reaped":
            (fdinfo_dir / str(fd)).write_text("Pid:\t-1\n", encoding="utf-8")
        elif case != "pidfd_enoent":
            (fdinfo_dir / str(fd)).write_text(f"Pid:\t{pid}\n", encoding="utf-8")
        return fd

    monkeypatch.setattr(turbo_freeze, "_PROC_ROOT", fake_proc)
    monkeypatch.setattr(turbo_freeze.os, "pidfd_open", _fake_pidfd_open, raising=False)
    signals_sent: list[tuple[int, int]] = []
    monkeypatch.setattr(
        _signal,
        "pidfd_send_signal",
        lambda fd, sig, *_a: signals_sent.append((fd, int(sig))),
        raising=False,
    )

    client = NativeTurboClient(paths=paths, list_devices_fn=lambda: [])
    if case in {"confirmed_reaped", "confirmed_reused"}:
        res = client.thaw_device("phone")
        assert res["resumed_processes"] == 0
        assert signals_sent == []
    else:
        with pytest.raises(IphoneBridgeError):
            client.thaw_device("phone")
        assert signals_sent == []
        assert state_file.exists()


@pytest.mark.parametrize("mode", ["match", "swap_before", "swap_during", "missing", "unbound_ps"])
def test_round70_freeze_device_expected_uuid_enforces_target_before_signal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """R70 F1c: NativeTurboClient.freeze_device(..., expected_uuid=A) refuses swapped or missing
    targets before sending SIGSTOP or mutating cgroup.freeze."""
    import signal as _signal

    from simbox.turbo import pool as turbo_pool

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    paths = SimboxPaths(home=tmp_path / "home")
    folder_a = tmp_path / "device-a64-a"
    folder_a.mkdir()
    (folder_a / "data").mkdir()
    (folder_a / "sim.env").write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")
    folder_b = tmp_path / "device-a64-b"
    folder_b.mkdir()
    (folder_b / "data").mkdir()
    (folder_b / "sim.env").write_text(f"SIMULATOR_UDID={udid_b}\n", encoding="utf-8")
    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)
    fake_proc = tmp_path / "proc"
    uid = os.geteuid()
    pid_dir = fake_proc / "4242"
    pid_dir.mkdir(parents=True)
    (pid_dir / "status").write_text(f"Name:\tx86sim\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
    (pid_dir / "stat").write_text("4242 (x86sim) S " + " ".join(["0"] * 18) + " 777 0 0\n")
    (pid_dir / "cmdline").write_bytes(b"x86sim\x00--phone\x00phone\x00")
    monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda _name, **_kw: [(4242, 777)])
    monkeypatch.setattr(
        turbo_pool,
        "_open_verified_pidfd",
        lambda _pid, _uid, _st, **_kw: os.open(os.devnull, os.O_RDONLY),
    )
    list_calls = [0]

    def _list() -> list[Any]:
        list_calls[0] += 1
        if mode == "missing":
            return []
        if mode == "swap_before":
            return [
                {"name": "phone", "id": folder_b.name, "path": str(folder_b), "state": "Running"}
            ]
        if mode == "swap_during" and list_calls[0] >= 2:
            return [
                {"name": "phone", "id": folder_b.name, "path": str(folder_b), "state": "Running"}
            ]
        return [{"name": "phone", "id": folder_a.name, "path": str(folder_a), "state": "Running"}]

    signals: list[tuple[int, int]] = []

    def _r70_send_sig(fd: int, sig: int, *_a: Any) -> None:
        signals.append((fd, int(sig)))
        state_ch = "T" if sig == _signal.SIGSTOP else "S"
        (pid_dir / "stat").write_text(
            f"4242 (x86sim) {state_ch} " + " ".join(["0"] * 18) + " 777 0 0\n"
        )

    monkeypatch.setattr(
        _signal,
        "pidfd_send_signal",
        _r70_send_sig,
        raising=False,
    )
    client = NativeTurboClient(paths=paths, list_devices_fn=_list)
    ps_payload: dict[str, Any] = (
        {}
        if mode == "unbound_ps"
        else {"udid": udid_a, "processes": [{"linux_pid": 4242, "name": "SpringBoard"}]}
    )
    monkeypatch.setattr(client, "ps", lambda *_a, **_kw: ps_payload)
    if mode == "match":
        rec = client.freeze_device(
            "phone", proc_root=fake_proc, expected_uuid=udid_a, exclusive_cgroup=False
        )
        assert rec.device_uuid == udid_a
        assert len(signals) == 1
    else:
        with pytest.raises(IphoneBridgeError):
            client.freeze_device(
                "phone", proc_root=fake_proc, expected_uuid=udid_a, exclusive_cgroup=False
            )
        assert signals == []
        assert not (paths.native_freeze_dir / "phone.json").exists()


@pytest.mark.parametrize("interrupt_rollback", [True, False])
def test_round71_early_sigstop_rollback_interrupt_persists_unresumed_pids(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, interrupt_rollback: bool
) -> None:
    """CR R71 PRRT_kwDOWLcHvc7EHzp1: if KeyboardInterrupt interrupts early SIGSTOP rollback before
    SIGCONT completes, persist every remaining stopped PID with device_uuid=None; a clean rollback
    leaves no recovery record."""
    import errno as _errno
    import signal as _signal

    from simbox.turbo import pool as turbo_pool

    paths = SimboxPaths(home=tmp_path / "home")
    monkeypatch.setattr(
        turbo_pool,
        "_discover_device_pids",
        lambda _name, **_kw: [(4241, 666), (4242, 777), (4243, 888)],
    )
    fd_to_pid: dict[int, int] = {}

    def _fake_open_pidfd(pid: int, _uid: int, _st: int, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        fd_to_pid[fd] = pid
        return fd

    monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", _fake_open_pidfd)

    def _send_sig(fd: int, sig: int, *_a: Any) -> None:
        pid = fd_to_pid[fd]
        if pid in (4241, 4242) and sig == _signal.SIGSTOP:
            return
        if pid == 4243 and sig == _signal.SIGSTOP:
            raise PermissionError(_errno.EPERM, "last stop denied")
        if pid == 4242 and sig == _signal.SIGCONT and interrupt_rollback:
            raise KeyboardInterrupt("interrupted during rollback")

    monkeypatch.setattr(_signal, "pidfd_send_signal", _send_sig, raising=False)
    client = NativeTurboClient(paths=paths, list_devices_fn=lambda: [])
    monkeypatch.setattr(client, "ps", lambda *_a, **_kw: {})
    rec_path = paths.native_freeze_dir / "phone.json"
    if interrupt_rollback:
        with pytest.raises(KeyboardInterrupt, match="interrupted during rollback") as exc_info:
            client.freeze_device("phone", exclusive_cgroup=False)
        assert isinstance(exc_info.value.__context__, PermissionError)
        assert rec_path.exists()
        saved = json.loads(rec_path.read_text(encoding="utf-8"))
        assert saved.get("device_uuid") is None
        assert saved["pids"] == [{"pid": 4242, "starttime": 777}]
    else:
        with pytest.raises(IphoneBridgeError):
            client.freeze_device("phone", exclusive_cgroup=False)
        assert not rec_path.exists()


@pytest.mark.parametrize("env_mode", ["match", "mismatch", "missing"])
def test_round71_expected_uuid_freeze_binds_selected_pids_via_proc_environ(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, env_mode: str
) -> None:
    """CR R71 Outside #8: UUID-bound freeze verifies per-PID UUID binding via /proc/<pid>/environ
    when ps omits UUIDs, refusing missing or mismatched PIDs before signaling."""
    import signal as _signal

    from simbox.turbo import pool as turbo_pool
    from simbox.turbo.freeze import FreezeIdentityMismatchError

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    paths = SimboxPaths(home=tmp_path / "home")
    folder_a = tmp_path / "device-a64-phone"
    folder_a.mkdir()
    (folder_a / "data").mkdir()
    (folder_a / "sim.env").write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")

    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)
    fake_proc = tmp_path / "proc"
    pid_dir = fake_proc / "4242"
    fdinfo_dir = fake_proc / "self" / "fdinfo"
    pid_dir.mkdir(parents=True)
    fdinfo_dir.mkdir(parents=True)
    my_uid = os.geteuid()
    (pid_dir / "status").write_text(
        f"Uid:\t{my_uid}\t{my_uid}\t{my_uid}\t{my_uid}\n", encoding="utf-8"
    )
    (pid_dir / "stat").write_text(
        "4242 (x86sim) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 777 0\n", encoding="utf-8"
    )
    (pid_dir / "cmdline").write_bytes(b"/usr/bin/x86sim\x00--root\x00/tmp/device-a64-phone\x00")
    if env_mode == "match":
        (pid_dir / "environ").write_bytes(f"SIMULATOR_UDID={udid_a}\x00".encode())
    elif env_mode == "mismatch":
        (pid_dir / "environ").write_bytes(f"SIMULATOR_UDID={udid_b}\x00".encode())
    else:
        (pid_dir / "environ").write_bytes(b"PATH=/usr/bin\x00")

    monkeypatch.setattr(
        turbo_pool,
        "_open_verified_pidfd",
        lambda _pid, _uid, _st, **_kw: os.open(os.devnull, os.O_RDONLY),
    )
    signals: list[int] = []

    def _r71_send_sig(_fd: int, sig: int, *_a: Any) -> None:
        signals.append(int(sig))
        state_ch = "T" if sig == _signal.SIGSTOP else "S"
        (pid_dir / "stat").write_text(
            f"4242 (x86sim) {state_ch} 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 777 0\n",
            encoding="utf-8",
        )

    monkeypatch.setattr(
        _signal,
        "pidfd_send_signal",
        _r71_send_sig,
        raising=False,
    )
    client = NativeTurboClient(
        paths=paths,
        list_devices_fn=lambda: [
            {"name": "phone", "id": folder_a.name, "path": str(folder_a), "state": "Running"}
        ],
    )
    monkeypatch.setattr(client, "ps", lambda *_a, **_kw: {})
    if env_mode == "match":
        rec = client.freeze_device(
            "phone", proc_root=fake_proc, expected_uuid=udid_a, exclusive_cgroup=False
        )
        assert rec.device_uuid == udid_a
        assert len(signals) == 1
    else:
        with pytest.raises(FreezeIdentityMismatchError):
            client.freeze_device(
                "phone", proc_root=fake_proc, expected_uuid=udid_a, exclusive_cgroup=False
            )
        assert signals == []
        assert not (paths.native_freeze_dir / "phone.json").exists()


@pytest.mark.parametrize("reused", [True, False])
def test_round72_ps_report_reused_pid_refused_while_unchanged_pid_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reused: bool
) -> None:
    """CR R72 PRRT_kwDOWLcHvc7EIoGt: a ps report PID binding only matches the process generation
    observed before ps ran; if the PID is reused with a newer starttime, the replacement is not
    signaled, whereas an unchanged PID is stopped."""
    import signal as _signal

    from simbox.turbo import pool as turbo_pool
    from simbox.turbo.freeze import FreezeIdentityMismatchError

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    paths = SimboxPaths(home=tmp_path / "home")
    folder_a = tmp_path / "device-a64-phone"
    folder_a.mkdir()
    (folder_a / "data").mkdir()
    (folder_a / "sim.env").write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")

    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)
    fake_proc = tmp_path / "proc"
    uid = os.geteuid()
    pid_dir = fake_proc / "4242"
    pid_dir.mkdir(parents=True)
    (pid_dir / "status").write_text(f"Name:\tx86sim\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
    (pid_dir / "stat").write_text("4242 (x86sim) S " + " ".join(["0"] * 18) + " 100 0 0\n")
    (pid_dir / "cmdline").write_bytes(b"/usr/bin/x86sim\x00/data/device-a64-phone/sim\x00")
    (pid_dir / "exe").symlink_to("/usr/bin/x86sim")

    signals: list[int] = []
    monkeypatch.setattr(
        turbo_pool,
        "_open_verified_pidfd",
        lambda _pid, _uid, _st, **_kw: os.open(os.devnull, os.O_RDONLY),
    )

    def _r72_reused_send_sig(_fd: int, sig: int, *_a: Any) -> None:
        signals.append(int(sig))
        state_ch = "T" if sig == _signal.SIGSTOP else "S"
        (pid_dir / "stat").write_text(
            f"4242 (x86sim) {state_ch} " + " ".join(["0"] * 18) + " 100 0 0\n"
        )

    monkeypatch.setattr(
        _signal,
        "pidfd_send_signal",
        _r72_reused_send_sig,
        raising=False,
    )
    client = NativeTurboClient(
        paths=paths,
        list_devices_fn=lambda: [
            {"name": "phone", "id": folder_a.name, "path": str(folder_a), "state": "Running"}
        ],
    )

    def _ps(*_a: Any, **_kw: Any) -> dict[str, Any]:
        if reused:
            # PID 4242 exits and is reused by a newer process with starttime=200 and no UUID.
            (pid_dir / "stat").write_text("4242 (x86sim) S " + " ".join(["0"] * 18) + " 200 0 0\n")
        return {"udid": udid_a, "processes": [{"linux_pid": 4242, "name": "SpringBoard"}]}

    monkeypatch.setattr(client, "ps", _ps)
    if reused:
        with pytest.raises(FreezeIdentityMismatchError):
            client.freeze_device(
                "phone", proc_root=fake_proc, expected_uuid=udid_a, exclusive_cgroup=False
            )
        assert signals == []
        assert not (paths.native_freeze_dir / "phone.json").exists()
    else:
        rec = client.freeze_device(
            "phone", proc_root=fake_proc, expected_uuid=udid_a, exclusive_cgroup=False
        )
        assert rec.device_uuid == udid_a
        assert signals == [int(_signal.SIGSTOP)]


@pytest.mark.parametrize("second_bound", [False, True])
def test_round72_partial_unknown_uuid_process_refuses_pinned_freeze(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, second_bound: bool
) -> None:
    """CR R72 PRRT_kwDOWLcHvc7EIoG1: with expected_uuid=A, if two genuine device processes exist
    and one has unknown UUID ownership, refuse the pinned freeze before any signal rather than
    silently skipping it and reporting a partial freeze as success."""
    import signal as _signal

    from simbox.turbo import pool as turbo_pool
    from simbox.turbo.freeze import FreezeIdentityMismatchError

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    paths = SimboxPaths(home=tmp_path / "home")
    folder_a = tmp_path / "device-a64-phone"
    folder_a.mkdir()
    (folder_a / "data").mkdir()
    (folder_a / "sim.env").write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")

    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)
    fake_proc = tmp_path / "proc"
    uid = os.geteuid()
    for pid, st, write_env in ((4242, 100, True), (4243, 101, second_bound)):
        pdir = fake_proc / str(pid)
        pdir.mkdir(parents=True)
        (pdir / "status").write_text(f"Name:\tx86sim\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
        (pdir / "stat").write_text(f"{pid} (x86sim) S " + " ".join(["0"] * 18) + f" {st} 0 0\n")
        (pdir / "cmdline").write_bytes(b"/usr/bin/x86sim\x00/data/device-a64-phone/sim\x00")
        (pdir / "exe").symlink_to("/usr/bin/x86sim")
        if write_env:
            (pdir / "environ").write_bytes(f"SIMULATOR_UDID={udid_a}\x00".encode())

    signals: list[int] = []
    fd_to_pid_st: dict[int, tuple[int, int]] = {}

    def _r72_partial_open(pid: int, _uid: int, st: int, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        fd_to_pid_st[fd] = (pid, st)
        return fd

    def _r72_partial_send(fd: int, sig: int, *_a: Any) -> None:
        signals.append(int(sig))
        pid, st = fd_to_pid_st[fd]
        state_ch = "T" if sig == _signal.SIGSTOP else "S"
        (fake_proc / str(pid) / "stat").write_text(
            f"{pid} (x86sim) {state_ch} " + " ".join(["0"] * 18) + f" {st} 0 0\n"
        )

    monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", _r72_partial_open)
    monkeypatch.setattr(
        _signal,
        "pidfd_send_signal",
        _r72_partial_send,
        raising=False,
    )
    client = NativeTurboClient(
        paths=paths,
        list_devices_fn=lambda: [
            {"name": "phone", "id": folder_a.name, "path": str(folder_a), "state": "Running"}
        ],
    )
    monkeypatch.setattr(client, "ps", lambda *_a, **_kw: {})
    if second_bound:
        rec = client.freeze_device(
            "phone", proc_root=fake_proc, expected_uuid=udid_a, exclusive_cgroup=False
        )
        assert rec.device_uuid == udid_a
        assert len(signals) == 2
    else:
        with pytest.raises(FreezeIdentityMismatchError):
            client.freeze_device(
                "phone", proc_root=fake_proc, expected_uuid=udid_a, exclusive_cgroup=False
            )
        assert signals == []
        assert not (paths.native_freeze_dir / "phone.json").exists()


@pytest.mark.parametrize("post_case", ["missing_rollback_ok", "missing_rollback_fails", "unpinned"])
def test_round72_pinned_freeze_missing_post_inventory_rolls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, post_case: str
) -> None:
    """CR R72 PRRT_kwDOWLcHvc7EIoG9: pinned freeze fails inside rollback scope when post-freeze
    inventory is missing, retaining the provisional record if rollback cannot finish, while
    unpinned freeze preserves best-effort enrichment."""
    import errno as _errno
    import signal as _signal

    from simbox.turbo import pool as turbo_pool
    from simbox.turbo.freeze import FreezeIdentityMismatchError

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    paths = SimboxPaths(home=tmp_path / "home")
    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)
    fake_proc = tmp_path / "proc"
    uid = os.geteuid()
    pdir = fake_proc / "4242"
    pdir.mkdir(parents=True)
    (pdir / "status").write_text(f"Name:\tx86sim\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
    (pdir / "stat").write_text("4242 (x86sim) S " + " ".join(["0"] * 18) + " 100 0 0\n")
    (pdir / "cmdline").write_bytes(b"/usr/bin/x86sim\x00/data/device-a64-phone/sim\x00")
    (pdir / "exe").symlink_to("/usr/bin/x86sim")
    (pdir / "environ").write_bytes(f"SIMULATOR_UDID={udid_a}\x00".encode())

    signals: list[int] = []

    def _send_sig(_fd: int, sig: int, *_a: Any) -> None:
        signals.append(int(sig))
        if post_case == "missing_rollback_fails" and sig == _signal.SIGCONT:
            raise PermissionError(_errno.EPERM, "rollback cont denied")
        state_ch = "T" if sig == _signal.SIGSTOP else "S"
        (pdir / "stat").write_text(
            f"4242 (x86sim) {state_ch} " + " ".join(["0"] * 18) + " 100 0 0\n"
        )

    monkeypatch.setattr(
        turbo_pool,
        "_open_verified_pidfd",
        lambda _pid, _uid, _st, **_kw: os.open(os.devnull, os.O_RDONLY),
    )
    monkeypatch.setattr(_signal, "pidfd_send_signal", _send_sig, raising=False)
    list_calls = [0]

    def _list() -> list[dict[str, Any]]:
        list_calls[0] += 1
        if list_calls[0] >= 2 and signals:
            return []
        return [{"name": "phone", "id": udid_a, "state": "Running"}]

    client = NativeTurboClient(paths=paths, list_devices_fn=_list)
    monkeypatch.setattr(client, "ps", lambda *_a, **_kw: {})
    state_file = paths.native_freeze_dir / "phone.json"

    if post_case == "unpinned":
        rec = client.freeze_device("phone", proc_root=fake_proc, exclusive_cgroup=False)
        assert rec.device_uuid is None
        assert state_file.exists()
        assert signals == [int(_signal.SIGSTOP)]
    elif post_case == "missing_rollback_ok":
        with pytest.raises(FreezeIdentityMismatchError):
            client.freeze_device(
                "phone", proc_root=fake_proc, expected_uuid=udid_a, exclusive_cgroup=False
            )
        assert signals == [int(_signal.SIGSTOP), int(_signal.SIGCONT)]
        assert not state_file.exists()
    else:
        with pytest.raises(FreezeIdentityMismatchError):
            client.freeze_device(
                "phone", proc_root=fake_proc, expected_uuid=udid_a, exclusive_cgroup=False
            )
        assert signals == [int(_signal.SIGSTOP), int(_signal.SIGCONT)]
        assert state_file.exists()
        saved = json.loads(state_file.read_text(encoding="utf-8"))
        assert saved.get("device_uuid") is None


def test_round72_rollback_fingerprints_saved_bytes_and_thaw_waits_for_cgroup_refreeze(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R72 PRRT_kwDOWLcHvc7EIoHB & PRRT_kwDOWLcHvc7EIoHF:
    - _rollback_freeze fingerprints the actual on-disk bytes rather than an updated in-memory
      record, so a reformatted copy of the provisional record still matches the thaw intent;
      corrupt on-disk bytes fail closed without unfreezing.
    - thaw_device cgroup re-freeze rollback requires bounded cgroup.events confirmation before
      retiring the thaw intent."""
    from dataclasses import replace

    from simbox.turbo import pool as turbo_pool
    from simbox.turbo.freeze import (
        FrozenDeviceRecord,
        freeze_record_fingerprint,
        thaw_intent_paths,
    )

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    paths = SimboxPaths(home=tmp_path / "home")
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True)
    state_file = paths.native_freeze_dir / "phone.json"

    provisional = FrozenDeviceRecord(
        device="phone",
        method="sigstop",
        frozen_at="2026-01-01T00:00:00+00:00",
        cgroup_freeze_file=None,
        pids=((4242, 100),),
        device_uuid=None,
    )
    enriched = replace(provisional, device_uuid=udid_a)
    state_file.write_text(json.dumps(provisional.to_dict()), encoding="utf-8")

    # 1. Provisional bytes on disk + enriched in-memory record: intent must carry provisional fp.
    recorded_intents: list[dict[str, Any]] = []
    real_write_intent = turbo_pool._write_thaw_intent

    def _spy_write_intent(*args: Any, **kwargs: Any) -> Path:
        intent_path = real_write_intent(*args, **kwargs)
        parsed = json.loads(intent_path.read_text(encoding="utf-8"))
        assert isinstance(parsed, dict)
        recorded_intents.append(parsed)
        return intent_path

    client = NativeTurboClient(paths=paths, list_devices_fn=lambda: [])
    monkeypatch.setattr(turbo_pool, "_write_thaw_intent", _spy_write_intent)
    monkeypatch.setattr(client, "_thaw_record_best_effort", lambda *_a, **_kw: False)
    client._rollback_freeze(enriched, state_file, saved=True, proc_root=None, cgroup_root=None)
    assert len(recorded_intents) == 1
    assert recorded_intents[0]["record_fingerprint"] == freeze_record_fingerprint(provisional)
    assert recorded_intents[0]["record_fingerprint"] != freeze_record_fingerprint(enriched)
    assert recorded_intents[0].get("device_uuid") is None

    # Corrupt on-disk bytes must fail closed without invoking _thaw_record_best_effort.
    state_file.write_text("{corrupt", encoding="utf-8")
    thaw_called = [False]
    monkeypatch.setattr(
        client,
        "_thaw_record_best_effort",
        lambda *_a, **_kw: thaw_called.__setitem__(0, True) or True,
    )
    client._rollback_freeze(enriched, state_file, saved=True, proc_root=None, cgroup_root=None)
    assert thaw_called == [False]

    # 2. Cgroup re-freeze rollback waits for confirmation before retiring thaw intent.
    paths2 = SimboxPaths(home=tmp_path / "home2")
    paths2.native_freeze_dir.mkdir(parents=True, exist_ok=True)
    cg_root = tmp_path / "cgroup"
    cg_dir = cg_root / "x86sim-phone"
    cg_dir.mkdir(parents=True)
    cg_freeze = cg_dir / "cgroup.freeze"
    cg_freeze.write_text("1\n", encoding="utf-8")
    cg_events = cg_dir / "cgroup.events"
    cg_events.write_text("frozen 0\n", encoding="utf-8")
    cg_st = cg_dir.stat()
    cg_rec = FrozenDeviceRecord(
        device="phone",
        method="cgroup_v2",
        frozen_at="2026-01-01T00:00:00+00:00",
        cgroup_freeze_file=str(cg_freeze),
        pids=(),
        cgroup_dev=cg_st.st_dev,
        cgroup_ino=cg_st.st_ino,
    )
    cg_state_file = paths2.native_freeze_dir / "phone.json"
    cg_state_file.write_text(json.dumps(cg_rec.to_dict()), encoding="utf-8")

    observed_timeouts: list[float | None] = []
    real_write_cg = turbo_pool._write_cgroup_freeze_value

    def _spy_write_cg(path: Path, val: str, **kw: Any) -> tuple[int, int]:
        if val == "1":
            observed_timeouts.append(kw.get("wait_frozen_timeout"))
        return real_write_cg(path, val, **kw)

    import simbox.turbo.freeze as turbo_freeze

    clock = [0.0]
    sleep_polls = [0]
    flip_on_sleep = [False]

    def _fake_monotonic() -> float:
        clock[0] += 2.0
        return clock[0]

    def _fake_sleep(_dt: float) -> None:
        sleep_polls[0] += 1
        if flip_on_sleep[0] and cg_freeze.read_text(encoding="utf-8").strip() == "1":
            cg_events.write_text("frozen 1\n", encoding="utf-8")

    monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", _spy_write_cg)
    monkeypatch.setattr(turbo_freeze.time, "monotonic", _fake_monotonic)
    monkeypatch.setattr(turbo_freeze.time, "sleep", _fake_sleep)
    monkeypatch.setattr(
        turbo_pool,
        "_finalize_in_place_invalidation",
        lambda *_a, **_kw: ("failed", PermissionError("in-place denied")),
    )
    real_unlink = Path.unlink

    def _deny_state_unlink(self: Path, *a: Any, **kw: Any) -> None:
        if self == cg_state_file:
            raise PermissionError("unlink denied")
        real_unlink(self, *a, **kw)

    monkeypatch.setattr(Path, "unlink", _deny_state_unlink)
    client2 = NativeTurboClient(paths=paths2, list_devices_fn=lambda: [])
    # Negative case: cgroup.events stays frozen 0 through the deadline in real _wait_cgroup_frozen.
    with pytest.raises(IphoneBridgeError, match="may still be running") as exc_neg:
        client2.thaw_device("phone", cgroup_root=cg_root)
    assert observed_timeouts and observed_timeouts[0] is not None and observed_timeouts[0] > 0
    assert sleep_polls[0] >= 1
    assert client2.last_thaw_left_running is True
    assert getattr(exc_neg.value, "thaw_left_running", None) is True
    assert any(p.exists() for p in thaw_intent_paths(paths2.native_freeze_dir, "phone"))

    # Positive control: start with frozen 0, flip cgroup.events to frozen 1 only after the
    # real re-freeze writer writes "1" to cgroup.freeze and _wait_cgroup_frozen polls.
    for ip in thaw_intent_paths(paths2.native_freeze_dir, "phone"):
        ip.unlink(missing_ok=True)
    cg_events.write_text("frozen 0\n", encoding="utf-8")
    sleep_polls[0] = 0
    flip_on_sleep[0] = True
    with pytest.raises(IphoneBridgeError, match="device was re-frozen") as exc_pos:
        client2.thaw_device("phone", cgroup_root=cg_root)
    assert sleep_polls[0] >= 1
    assert cg_events.read_text(encoding="utf-8").strip() == "frozen 1"
    assert client2.last_thaw_left_running is False
    assert getattr(exc_pos.value, "thaw_left_running", None) is False
    assert not any(p.exists() for p in thaw_intent_paths(paths2.native_freeze_dir, "phone"))


def test_round73_turbo_pinned_freeze_eio_sibling_claims_depth_and_thaw_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R73 PRRT_kwDOWLcHvc7EJVmx, PRRT_kwDOWLcHvc7EJVm3, PRRT_kwDOWLcHvc7EJVm6, Outside #1:
    1. Pinned freeze refuses before signaling when a matching live candidate's status read
       returns EIO in either the explicit-PID or procfs-scan branch, while preserving
       confirmed exits (ENOENT), verified foreign UIDs, and unpinned freeze behavior.
    2. Turbo's inventory UUID uniqueness check counts conflicting sim.env sibling claims
       (rejects A/B sibling, allows C/D control).
    3. Rollback record depth check runs on JSON text before strict_json_loads and handles
       RecursionError in the same recovery branch without unfreezing.
    4. thaw_device binds thaw_left_running to the individual call and never resets
       last_thaw_left_running before acquiring .freeze.lock."""
    import errno as errno_mod

    import simbox.turbo.freeze as turbo_freeze
    import simbox.turbo.pool as turbo_pool
    from simbox.native.models import X86SimDevice
    from simbox.turbo.freeze import (
        MAX_FREEZE_JSON_DEPTH,
        FreezeIdentityMismatchError,
        FrozenDeviceRecord,
        _discover_device_pids,
    )
    from simbox.turbo.pool import _match_unique_inventory_uuid

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    udid_c = "33333333-aaaa-4bbb-8ccc-333333333333"
    udid_d = "44444444-aaaa-4bbb-8ccc-444444444444"

    # 1. PRRT_kwDOWLcHvc7EJVmx: EIO on second matching process status refuses pinned discovery.
    fake_proc = tmp_path / "proc"
    my_uid = os.geteuid()

    def _mk_proc(pid: int, *, uid: int = my_uid, start: int = 1000, uuid_env: str = udid_a) -> Path:
        pdir = fake_proc / str(pid)
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "status").write_text(f"Name:\tx86sim\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
        (pdir / "stat").write_text(f"{pid} (x86sim) S " + " ".join(["0"] * 18) + f" {start} 0 0\n")
        (pdir / "cmdline").write_bytes(b"/usr/bin/x86sim\x00--device\x00device-a64-phone\x00")
        (pdir / "environ").write_bytes(f"SIMULATOR_UDID={uuid_env}\x00".encode())
        return pdir

    _mk_proc(20001, start=1111)
    p2_dir = _mk_proc(20002, start=2222)
    p2_status = p2_dir / "status"

    real_read_sysfs = turbo_freeze._read_bounded_sysfs_text

    def _eio_on_p2_status(path: Path, **kw: Any) -> str | None:
        if path == p2_status:
            if kw.get("raise_on_io_error"):
                raise OSError(errno_mod.EIO, "simulated procfs EIO")
            return None
        return real_read_sysfs(path, **kw)

    monkeypatch.setattr(turbo_freeze, "_read_bounded_sysfs_text", _eio_on_p2_status)
    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)
    live_state: dict[int, str] = {
        20001: "live",
        20002: "live",
        20003: "permission_denied",
    }

    def _fake_kill_r73(pid: int, sig: int) -> None:
        assert sig == 0
        st = live_state.get(pid, "exited")
        if st == "exited":
            raise ProcessLookupError(errno_mod.ESRCH, "exited")
        if st == "permission_denied":
            raise PermissionError(errno_mod.EPERM, "permission denied")

    monkeypatch.setattr(os, "kill", _fake_kill_r73)

    # Branch 1 (explicit ps_pids): pinned freeze fails closed before any signal.
    with pytest.raises(FreezeIdentityMismatchError, match="20002"):
        _discover_device_pids(
            "phone",
            ps_pids=[20001, 20002],
            proc_root=fake_proc,
            expected_uuid=udid_a,
        )

    # Branch 2 (procfs scan with ps_pids=()): pinned freeze also fails closed on PID 20002.
    with pytest.raises(FreezeIdentityMismatchError, match="20002"):
        _discover_device_pids(
            "phone",
            ps_pids=[],
            proc_root=fake_proc,
            expected_uuid=udid_a,
        )

    # Unpinned discovery preserves prior behavior (skips unreadable 20002, returns 20001).
    assert _discover_device_pids("phone", ps_pids=[20001, 20002], proc_root=fake_proc) == [
        (20001, 1111)
    ]

    # Confirmed exit (ENOENT + ESRCH) and verified foreign UID both allow pinned freeze of 20001.
    monkeypatch.setattr(turbo_freeze, "_read_bounded_sysfs_text", real_read_sysfs)
    p2_status.unlink()
    live_state[20002] = "exited"
    assert _discover_device_pids(
        "phone", ps_pids=[20001, 20002], proc_root=fake_proc, expected_uuid=udid_a
    ) == [(20001, 1111)]

    _mk_proc(20003, uid=my_uid + 1, start=3333)
    assert _discover_device_pids(
        "phone", ps_pids=[20001, 20003], proc_root=fake_proc, expected_uuid=udid_a
    ) == [(20001, 1111)]

    # 2. PRRT_kwDOWLcHvc7EJVm3: Turbo's UUID uniqueness check counts conflicting sim.env claims.
    folder_a = tmp_path / "device-a64-phone"
    (folder_a / "data").mkdir(parents=True)
    (folder_a / "sim.env").write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")

    folder_ab = tmp_path / "device-a64-sib-ab"
    (folder_ab / "data").mkdir(parents=True)
    (folder_ab / "sim.env").write_text(
        f"SIMULATOR_UDID={udid_a}\nSIMULATOR_UDID={udid_b}\n", encoding="utf-8"
    )

    folder_cd = tmp_path / "device-a64-sib-cd"
    (folder_cd / "data").mkdir(parents=True)
    (folder_cd / "sim.env").write_text(
        f"SIMULATOR_UDID={udid_c}\nSIMULATOR_UDID={udid_d}\n", encoding="utf-8"
    )

    dev_phone = X86SimDevice(
        name="phone",
        id="device-a64-phone",
        model="iPhone 18 Pro",
        os_version="iOS 27.2",
        state="Running",
        installed=True,
        home=True,
        responsive=True,
        hung=False,
        memory_mb=128.0,
        gpu_memory_mb=0.0,
        cpu_pct=0.0,
        processes=1,
        uptime_ms=10,
        path=str(folder_a),
    )
    sib_ab = X86SimDevice(
        name="other",
        id=udid_b,
        model="iPhone 18 Pro",
        os_version="iOS 27.2",
        state="Stopped",
        installed=True,
        home=False,
        responsive=None,
        hung=False,
        memory_mb=0.0,
        gpu_memory_mb=0.0,
        cpu_pct=0.0,
        processes=0,
        uptime_ms=0,
        path=str(folder_ab),
    )
    sib_cd = X86SimDevice(
        name="other2",
        id=udid_c,
        model="iPhone 18 Pro",
        os_version="iOS 27.2",
        state="Stopped",
        installed=True,
        home=False,
        responsive=None,
        hung=False,
        memory_mb=0.0,
        gpu_memory_mb=0.0,
        cpu_pct=0.0,
        processes=0,
        uptime_ms=0,
        path=str(folder_cd),
    )
    assert _match_unique_inventory_uuid([dev_phone, sib_ab], "phone") is None
    assert _match_unique_inventory_uuid([dev_phone, sib_cd], "phone") == udid_a

    # 3. PRRT_kwDOWLcHvc7EJVm6: depth check runs on raw JSON text before strict_json_loads,
    #    and RecursionError is caught cleanly without unfreezing.
    paths3 = SimboxPaths(home=tmp_path / "depth-rb")
    paths3.native_freeze_dir.mkdir(parents=True, exist_ok=True)
    rb_state = paths3.native_freeze_dir / "phone.json"
    deep_depth = MAX_FREEZE_JSON_DEPTH + 10
    rb_state.write_text("[" * deep_depth + "]" * deep_depth, encoding="utf-8")
    rb_rec = FrozenDeviceRecord(
        device="phone",
        method="sigstop",
        frozen_at="2026-01-01T00:00:00+00:00",
        cgroup_freeze_file=None,
        pids=((12345, 67890),),
    )
    client3 = NativeTurboClient(paths=paths3, list_devices_fn=lambda: [])
    thaw_invoked = [False]
    monkeypatch.setattr(
        client3,
        "_thaw_record_best_effort",
        lambda *_a, **_kw: thaw_invoked.__setitem__(0, True) or True,
    )
    strict_called = [False]
    real_strict_loads = turbo_freeze._strict_json_loads

    def _spy_strict_loads(text: str) -> Any:
        strict_called[0] = True
        return real_strict_loads(text)

    monkeypatch.setattr(turbo_freeze, "_strict_json_loads", _spy_strict_loads)
    client3._rollback_freeze(rb_rec, rb_state, saved=True, proc_root=None, cgroup_root=None)
    assert strict_called == [False]
    assert thaw_invoked == [False]

    # Direct RecursionError from strict_json_loads is also caught in the same branch.
    rb_state.write_text('{"device": "phone"}', encoding="utf-8")
    monkeypatch.setattr(
        turbo_freeze,
        "_strict_json_loads",
        lambda _text: (_ for _ in ()).throw(RecursionError("nested")),
    )
    client3._rollback_freeze(rb_rec, rb_state, saved=True, proc_root=None, cgroup_root=None)
    assert thaw_invoked == [False]
    monkeypatch.setattr(turbo_freeze, "_strict_json_loads", real_strict_loads)

    # 4. Outside #1 (Turbo layer): pre-lock validation failure preserves last_thaw_left_running.
    client3.last_thaw_left_running = True
    with pytest.raises(IphoneBridgeError) as bad_exc:
        client3.thaw_device("phone", expected_uuid="not-a-uuid")
    assert getattr(bad_exc.value, "thaw_left_running", None) is False
    assert client3.last_thaw_left_running is True


def test_round74_completion_marker_refreeze_multi_pid_ki_and_scan_cmdline_eio(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R74 PRRT_kwDOWLcHvc7EJ39d, PRRT_kwDOWLcHvc7EJ39m, Outside #1:
    1. Re-freezing over a stale thawed tombstone or trusted repaired-empty marker durably
       removes the marker before freezing (refusing before stop if removal fails, and
       allowing clean rollback resume if the new record write fails).
    2. KeyboardInterrupt during a multi-PID sigstop thaw after a later PID's SIGCONT may
       have been delivered includes that PID in rollback and keeps thaw intent unless every
       such PID is confirmed stopped.
    3. Scan-only pinned discovery fails closed when /proc/<pid>/cmdline returns EIO for a
       live own-UID candidate or proc_root.iterdir() fails, while skipping confirmed exits,
       verified foreign UIDs, and preserving unpinned best-effort behavior."""
    import errno as errno_mod
    import signal as signal_mod

    import simbox.turbo.freeze as turbo_freeze
    import simbox.turbo.pool as turbo_pool
    from simbox.turbo.freeze import (
        FreezeIdentityMismatchError,
        FrozenDeviceRecord,
        _discover_device_pids,
        thaw_intent_paths,
    )

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"

    # 1. PRRT_kwDOWLcHvc7EJ39d: Stale completion markers (tombstone & trusted repaired-empty).
    def _run_stale_marker_case(marker_kind: str) -> None:
        paths = SimboxPaths(home=tmp_path / f"stale-{marker_kind}")
        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True)
        state_file = paths.native_freeze_dir / "phone.json"

        if marker_kind == "tombstone":
            state_file.write_text(
                json.dumps(
                    {
                        "device": "phone",
                        "thawed": True,
                        "thawed_at": "2026-12-15T00:00:00+00:00",
                    }
                ),
                encoding="utf-8",
            )
        else:
            state_file.write_bytes(b"")
            st = state_file.stat()
            turbo_pool._write_thaw_repair_marker(
                paths.native_freeze_dir,
                clean_dev="phone",
                state_file=state_file,
                state_dev=st.st_dev,
                state_ino=st.st_ino,
            )

        signals: list[tuple[int, int]] = []
        fd_map: dict[int, int] = {}

        def _open_pidfd(pid: int, *_a: Any, **_kw: Any) -> int:
            fd = os.open(os.devnull, os.O_RDONLY)
            fd_map[fd] = pid
            return fd

        def _send_sig(fd: int, sig: int, *_a: Any, **_kw: Any) -> None:
            signals.append((fd_map[fd], int(sig)))

        client = NativeTurboClient(paths=paths, list_devices_fn=lambda: [])
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(31001, 555)])
        monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", _open_pidfd)
        monkeypatch.setattr(turbo_pool.signal, "pidfd_send_signal", _send_sig, raising=False)
        monkeypatch.setattr(client, "ps", lambda *_a, **_kw: {"processes": []})

        # 1a. If stale completion marker cannot be unlinked, freeze fails BEFORE any SIGSTOP.
        orig_unlink = Path.unlink

        def _deny_unlink(self: Path, *a: Any, **kw: Any) -> None:
            if self == state_file:
                raise PermissionError(errno_mod.EACCES, "cannot unlink marker")
            orig_unlink(self, *a, **kw)

        with monkeypatch.context() as mp:
            mp.setattr(Path, "unlink", _deny_unlink)
            with pytest.raises(IphoneBridgeError, match="could not be durably removed"):
                client.freeze_device("phone", exclusive_cgroup=False)
        assert signals == []

        # 1b. When marker IS durably removed and atomic_write_json fails before replacement,
        #     rollback resumes the device (SIGCONT) instead of leaving it stranded frozen.
        with monkeypatch.context() as mp:
            mp.setattr(
                turbo_pool,
                "atomic_write_json",
                lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno_mod.ENOSPC, "disk full")),
            )
            with pytest.raises(IphoneBridgeError, match="Failed to save freeze metadata"):
                client.freeze_device("phone", exclusive_cgroup=False)
        assert signals == [(31001, int(signal_mod.SIGSTOP)), (31001, int(signal_mod.SIGCONT))]
        assert not state_file.exists()

    for kind in ("tombstone", "repair"):
        _run_stale_marker_case(kind)

    # 2. PRRT_kwDOWLcHvc7EJ39m: Multi-PID sigstop thaw interrupted right after PID 2's SIGCONT.
    def _run_multi_pid_ki_case(fail_p2_refreeze: bool) -> None:
        paths2 = SimboxPaths(home=tmp_path / f"multi-pid-{fail_p2_refreeze}")
        paths2.native_freeze_dir.mkdir(parents=True, exist_ok=True)
        proc2 = tmp_path / f"multi-pid-proc-{fail_p2_refreeze}"
        my_uid2 = os.geteuid()
        for p_num, p_st in ((32001, 111), (32002, 222)):
            pdir2 = proc2 / str(p_num)
            pdir2.mkdir(parents=True, exist_ok=True)
            (pdir2 / "cmdline").write_bytes(b"x86sim\x00")
            (pdir2 / "status").write_text(
                f"Name:\tx86sim\nUid:\t{my_uid2}\t{my_uid2}\t{my_uid2}\t{my_uid2}\n"
            )
            (pdir2 / "stat").write_text(
                f"{p_num} (x86sim) T " + " ".join(["0"] * 18) + f" {p_st} 0 0\n"
            )
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at="2026-01-01T00:00:00+00:00",
            cgroup_freeze_file=None,
            pids=((32001, 111), (32002, 222)),
            device_uuid=udid_a,
        )
        (paths2.native_freeze_dir / "phone.json").write_text(
            json.dumps(rec.to_dict()), encoding="utf-8"
        )
        sig_log: list[tuple[int, int]] = []
        fd_to_pid_st: dict[int, tuple[int, int]] = {}

        def _open_p(pid: int, _uid: int, st: int, *_a: Any, **_kw: Any) -> int:
            fd = os.open(os.devnull, os.O_RDONLY)
            fd_to_pid_st[fd] = (pid, st)
            return fd

        def _sig_hook(fd: int, sig: int, *_a: Any, **_kw: Any) -> None:
            pid, st = fd_to_pid_st[fd]
            sig_log.append((pid, int(sig)))
            if pid == 32002 and sig == signal_mod.SIGCONT:
                (proc2 / str(pid) / "stat").write_text(
                    f"{pid} (x86sim) S " + " ".join(["0"] * 18) + f" {st} 0 0\n"
                )
                # Interrupt arrives after SIGCONT was delivered to PID 2, before append.
                raise KeyboardInterrupt("ctrl-c after pid 2 SIGCONT")
            if fail_p2_refreeze and pid == 32002 and sig == signal_mod.SIGSTOP:
                raise PermissionError(errno_mod.EPERM, "cannot refreeze pid 2")
            state_ch = "T" if sig == signal_mod.SIGSTOP else "S"
            (proc2 / str(pid) / "stat").write_text(
                f"{pid} (x86sim) {state_ch} " + " ".join(["0"] * 18) + f" {st} 0 0\n"
            )

        client2 = NativeTurboClient(paths=paths2, list_devices_fn=lambda: [])
        with monkeypatch.context() as mp:
            mp.setattr(os, "kill", lambda pid, sig: None)
            mp.setattr(turbo_pool, "_discover_device_pids", _discover_device_pids)
            mp.setattr(turbo_pool, "_open_verified_pidfd", _open_p)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _sig_hook, raising=False)
            with pytest.raises(KeyboardInterrupt, match="ctrl-c after pid 2 SIGCONT") as ki_info:
                client2.thaw_device("phone", proc_root=proc2)

        assert (32001, int(signal_mod.SIGSTOP)) in sig_log
        assert (32002, int(signal_mod.SIGSTOP)) in sig_log
        intents_left = [
            p for p in thaw_intent_paths(paths2.native_freeze_dir, "phone") if p.exists()
        ]
        if fail_p2_refreeze:
            assert getattr(ki_info.value, "thaw_left_running", None) is True
            assert intents_left
        else:
            assert getattr(ki_info.value, "thaw_left_running", None) is False
            assert not intents_left

    for fail_refreeze in (False, True):
        _run_multi_pid_ki_case(fail_refreeze)

    # 3. Outside #1: Scan-only pinned discovery fails closed on cmdline EIO and procfs iterdir EIO.
    fake_proc = tmp_path / "proc-scan"
    my_uid = os.geteuid()
    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)
    scan_live: dict[int, str] = {
        20001: "live",
        20002: "live",
        20003: "permission_denied",
        20004: "exited",
    }

    def _fake_kill_r74(pid: int, sig: int) -> None:
        assert sig == 0
        st = scan_live.get(pid, "exited")
        if st == "exited":
            raise ProcessLookupError(errno_mod.ESRCH, "exited")
        if st == "permission_denied":
            raise PermissionError(errno_mod.EPERM, "permission denied")

    monkeypatch.setattr(os, "kill", _fake_kill_r74)

    def _mk_proc(pid: int, *, uid: int = my_uid, start: int = 1000) -> Path:
        pdir = fake_proc / str(pid)
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "status").write_text(f"Name:\tx86sim\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
        (pdir / "stat").write_text(f"{pid} (x86sim) S " + " ".join(["0"] * 18) + f" {start} 0 0\n")
        (pdir / "cmdline").write_bytes(b"/usr/bin/x86sim\x00--device\x00device-a64-phone\x00")
        (pdir / "environ").write_bytes(f"SIMULATOR_UDID={udid_a}\x00".encode())
        return pdir

    _mk_proc(20001, start=1111)
    p2_dir = _mk_proc(20002, start=2222)
    p3_foreign = _mk_proc(20003, uid=my_uid + 1, start=3333)
    p4_exited = _mk_proc(20004, start=4444)
    (p4_exited / "cmdline").unlink()

    real_read_cmd = turbo_freeze._read_proc_cmdline_args

    def _cmd_fault(pid: int, **kw: Any) -> list[str]:
        if pid == 20002:
            if kw.get("raise_on_io_error"):
                raise OSError(errno_mod.EIO, "cmdline EIO")
            return []
        if pid == 20003:
            if kw.get("raise_on_io_error"):
                raise PermissionError(errno_mod.EACCES, "foreign cmdline denied")
            return []
        return real_read_cmd(pid, **kw)

    with monkeypatch.context() as mp:
        mp.setattr(turbo_freeze, "_read_proc_cmdline_args", _cmd_fault)
        # Pinned scan fails closed on live own-UID PID 20002 cmdline EIO.
        with pytest.raises(FreezeIdentityMismatchError, match="20002"):
            _discover_device_pids("phone", ps_pids=[], proc_root=fake_proc, expected_uuid=udid_a)
        # Unpinned scan preserves best-effort behavior.
        assert _discover_device_pids("phone", ps_pids=[], proc_root=fake_proc) == [(20001, 1111)]

    # Removing PID 20002 leaves verified foreign-UID 20003 (EACCES) and exited 20004 (ENOENT) ->
    # both ruled out cleanly, allowing pinned freeze of verified PID 20001.
    for child in p2_dir.iterdir():
        child.unlink()
    p2_dir.rmdir()
    assert p3_foreign.is_dir()
    with monkeypatch.context() as mp:
        mp.setattr(turbo_freeze, "_read_proc_cmdline_args", _cmd_fault)
        assert _discover_device_pids(
            "phone", ps_pids=[], proc_root=fake_proc, expected_uuid=udid_a
        ) == [(20001, 1111)]

    # Failed proc_root.iterdir() fails closed for pinned freeze, keeps best-effort for unpinned.
    missing_proc = tmp_path / "missing-proc"
    with pytest.raises(FreezeIdentityMismatchError, match="could not be scanned"):
        _discover_device_pids("phone", ps_pids=[], proc_root=missing_proc, expected_uuid=udid_a)
    assert _discover_device_pids("phone", ps_pids=[], proc_root=missing_proc) == []


def test_round75_pinned_freeze_hidden_live_pid_and_retry_dir_sync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R75 PRRT_kwDOWLcHvc7EKRn2, PRRT_kwDOWLcHvc7EKRn3, PRRT_kwDOWLcHvc7EKRn-:
    1. Pinned discovery refuses to drop a live same-UID PID hidden by procfs (ENOENT/ESRCH
       on status, stat, or cmdline) across both explicit-PID and scanned-PID paths, while
       skipping PIDs proven exited (ESRCH from kill(pid, 0)) or foreign UID (EPERM from
       kill(pid, 0)), and keeping unpinned discovery best-effort.
    2. When unlink of a stale completion marker succeeds but fsync_dir_strict fails, a
       retry with the now-absent state file still runs fsync_dir_strict before SIGSTOP
       and refuses before signaling when the sync fails again, while preserving the early
       refusal for an active freeze record."""
    import errno as errno_mod
    import signal as signal_mod

    import simbox.turbo.pool as turbo_pool
    from simbox.turbo.freeze import (
        FreezeIdentityMismatchError,
        FrozenDeviceRecord,
        _discover_device_pids,
    )

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)

    # 1. PRRT_kwDOWLcHvc7EKRn2: Hidden live same-UID PID vs confirmed-exited vs foreign-UID.
    fake_proc = tmp_path / "proc-hidden"
    my_uid = os.geteuid()

    def _mk_proc(pid: int, *, start: int = 1000) -> Path:
        pdir = fake_proc / str(pid)
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "status").write_text(
            f"Name:\tx86sim\nUid:\t{my_uid}\t{my_uid}\t{my_uid}\t{my_uid}\n"
        )
        (pdir / "stat").write_text(f"{pid} (x86sim) S " + " ".join(["0"] * 18) + f" {start} 0 0\n")
        (pdir / "cmdline").write_bytes(b"/usr/bin/x86sim\x00--device\x00device-a64-phone\x00")
        (pdir / "environ").write_bytes(f"SIMULATOR_UDID={udid_a}\x00".encode())
        return pdir

    _mk_proc(30001, start=1111)
    # 30005 has readable /proc/<pid>/status proving foreign UID ownership.
    p5_foreign = fake_proc / "30005"
    p5_foreign.mkdir(parents=True, exist_ok=True)
    (p5_foreign / "status").write_text(
        f"Name:\tx86sim\nUid:\t{my_uid + 1}\t{my_uid + 1}\t{my_uid + 1}\t{my_uid + 1}\n"
    )
    live_map: dict[int, str] = {
        30001: "live",
        30002: "live",  # live same-UID, hidden in procfs (no status/cmdline)
        30003: "eperm",  # hidden in procfs + EPERM from kill(0) (indeterminate, NOT foreign)
        30004: "exited",  # confirmed exited
        30005: "eperm",  # verified foreign UID via status
    }

    def _fake_kill(pid: int, sig: int) -> None:
        assert sig == 0
        st = live_map.get(pid, "exited")
        if st == "exited":
            raise ProcessLookupError(errno_mod.ESRCH, "no such process")
        if st == "eperm":
            raise PermissionError(errno_mod.EPERM, "operation not permitted")

    monkeypatch.setattr(os, "kill", _fake_kill)

    # 1a. Explicit PID 30002 missing in procfs (ENOENT) but live under kill(0) -> pinned raises.
    with pytest.raises(FreezeIdentityMismatchError, match="30002"):
        _discover_device_pids(
            "phone", ps_pids=[30001, 30002], proc_root=fake_proc, expected_uuid=udid_a
        )
    # Explicit PID 30003 hidden in procfs with EPERM alone is indeterminate -> pinned raises.
    with pytest.raises(FreezeIdentityMismatchError, match="30003"):
        _discover_device_pids(
            "phone", ps_pids=[30001, 30003], proc_root=fake_proc, expected_uuid=udid_a
        )
    # Unpinned remains best-effort and skips hidden 30002 and 30003.
    assert _discover_device_pids("phone", ps_pids=[30001, 30002, 30003], proc_root=fake_proc) == [
        (30001, 1111)
    ]
    # Explicit confirmed-exited (30004) and verified foreign-UID (30005) are skipped cleanly.
    assert _discover_device_pids(
        "phone", ps_pids=[30001, 30004, 30005], proc_root=fake_proc, expected_uuid=udid_a
    ) == [(30001, 1111)]

    # 1b. Scanned PID 30002 has a directory entry whose cmdline returns ENOENT while live -> raises.
    p2_dir = fake_proc / "30002"
    p2_dir.mkdir()
    with pytest.raises(FreezeIdentityMismatchError, match="30002"):
        _discover_device_pids("phone", ps_pids=[], proc_root=fake_proc, expected_uuid=udid_a)
    # 1c. Scanned PID 30002 matches cmdline, then status returns ENOENT while live -> raises.
    (p2_dir / "cmdline").write_bytes(b"/usr/bin/x86sim\x00--device\x00device-a64-phone\x00")
    with pytest.raises(FreezeIdentityMismatchError, match="30002"):
        _discover_device_pids("phone", ps_pids=[], proc_root=fake_proc, expected_uuid=udid_a)
    # Once kill(0) confirms PID 30002 exited, pinned scan skips it and succeeds with 30001.
    live_map[30002] = "exited"
    assert _discover_device_pids(
        "phone", ps_pids=[], proc_root=fake_proc, expected_uuid=udid_a
    ) == [(30001, 1111)]

    # 2. PRRT_kwDOWLcHvc7EKRn3: Retry after unlink + failed fsync still syncs before SIGSTOP.
    paths = SimboxPaths(home=tmp_path / "retry-sync")
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True)
    state_file = paths.native_freeze_dir / "phone.json"
    state_file.write_text(
        json.dumps(
            {
                "device": "phone",
                "thawed": True,
                "thawed_at": "2026-12-15T00:00:00+00:00",
            }
        ),
        encoding="utf-8",
    )
    signals: list[tuple[int, int]] = []
    fd_map: dict[int, int] = {}

    def _open_pidfd(pid: int, *_a: Any, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        fd_map[fd] = pid
        return fd

    def _send_sig(fd: int, sig: int, *_a: Any, **_kw: Any) -> None:
        signals.append((fd_map[fd], int(sig)))

    sync_calls: list[Path] = []

    def _fail_sync(d: Path) -> None:
        sync_calls.append(d)
        raise OSError(errno_mod.EIO, "dir fsync failed")

    client = NativeTurboClient(paths=paths, list_devices_fn=lambda: [])
    with monkeypatch.context() as mp:
        mp.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(30001, 1111)])
        mp.setattr(turbo_pool, "_open_verified_pidfd", _open_pidfd)
        mp.setattr(turbo_pool.signal, "pidfd_send_signal", _send_sig, raising=False)
        mp.setattr(turbo_pool, "fsync_dir_strict", _fail_sync)
        mp.setattr(client, "ps", lambda *_a, **_kw: {"processes": []})

        # Attempt 1: unlinks tombstone, fails fsync_dir_strict -> refuses before SIGSTOP.
        with pytest.raises(IphoneBridgeError, match="could not be durably removed"):
            client.freeze_device("phone", exclusive_cgroup=False)
        assert not state_file.exists()
        assert len(sync_calls) == 1
        assert signals == []

        # Attempt 2 (retry): state file absent, still runs fsync_dir_strict before SIGSTOP.
        with pytest.raises(IphoneBridgeError, match="directory sync"):
            client.freeze_device("phone", exclusive_cgroup=False)
        assert len(sync_calls) == 2
        assert signals == []

        # Active freeze record still refuses early before calling fsync_dir_strict.
        active_rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at="2026-12-15T00:00:00+00:00",
            cgroup_freeze_file=None,
            pids=((30001, 1111),),
            device_uuid=udid_a,
        )
        state_file.write_text(json.dumps(active_rec.to_dict()), encoding="utf-8")
        with pytest.raises(IphoneBridgeError, match="already recorded as frozen"):
            client.freeze_device("phone", exclusive_cgroup=False)
        assert len(sync_calls) == 2
        assert signals == []
        assert int(signal_mod.SIGSTOP) not in [s for _, s in signals]


def test_round76_pinned_freeze_permission_denied_unmatched_ps_membership_and_early_sigstop_ki(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R76 PRRT_kwDOWLcHvc7EKjNB, PRRT_kwDOWLcHvc7EKjNC, Outside #1, & r4923265777:
    1. PermissionError (EPERM/EACCES) from kill(pid, 0) is indeterminate — never proof of
       foreign UID — so same-UID or hidden-status PIDs fail closed in both explicit and scan
       paths while verified foreign-UID status and ESRCH still skip cleanly.
    2. Explicit ps_pids whose status/stat raises OSError with live kill(0) fail closed even
       when cmdline does not match _pid_belongs_to_x86sim_device.
    3. UUID-pinned freeze re-verifies process membership and stopped state after SIGSTOP and
       cgroup freeze, allowing bounded retries only for verified late SIGSTOP targets.
    4. Each PID handle enters stopped_handles before SIGSTOP so a KeyboardInterrupt right after
       kernel delivery rolls back or persists a recovery record for that PID."""
    import errno as errno_mod
    import signal as signal_mod

    import simbox.turbo.freeze as turbo_freeze
    import simbox.turbo.pool as turbo_pool
    from simbox.turbo.freeze import (
        FreezeIdentityMismatchError,
        _discover_device_pids,
    )

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    my_uid = os.geteuid()
    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)

    # --- 1. PRRT_kwDOWLcHvc7EKjNB: Same-UID status + denied kill(0) fails closed ---
    proc_perm = tmp_path / "proc-perm"

    def _mk_proc(
        root: Path,
        pid: int,
        *,
        uid: int = my_uid,
        start: int = 1000,
        state: str = "S",
        cmdline: bytes = b"/usr/bin/x86sim\x00--device\x00device-a64-phone\x00",
        env: bytes | None = None,
    ) -> Path:
        pdir = root / str(pid)
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "status").write_text(f"Name:\tx86sim\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
        (pdir / "stat").write_text(
            f"{pid} (x86sim) {state} " + " ".join(["0"] * 18) + f" {start} 0 0\n"
        )
        (pdir / "cmdline").write_bytes(cmdline)
        if env is not None:
            (pdir / "environ").write_bytes(env)
        return pdir

    _mk_proc(proc_perm, 40001, start=1111, env=f"SIMULATOR_UDID={udid_a}\x00".encode())
    _mk_proc(proc_perm, 40002, start=2222, env=f"SIMULATOR_UDID={udid_a}\x00".encode())
    proc_foreign = tmp_path / "proc-foreign"
    _mk_proc(proc_foreign, 40001, start=1111, env=f"SIMULATOR_UDID={udid_a}\x00".encode())
    _mk_proc(proc_foreign, 40003, uid=my_uid + 1, start=3333)
    real_read_cmd = turbo_freeze._read_proc_cmdline_args

    for deny_errno in (errno_mod.EPERM, errno_mod.EACCES):
        with monkeypatch.context() as mp:

            def _kill_denied(pid: int, sig: int, *, _err: int = deny_errno) -> None:
                assert sig == 0
                if pid in {40002, 40003}:
                    raise PermissionError(_err, "lsm/signal denied")

            def _cmd_fail(pid: int, **kw: Any) -> list[str]:
                if pid in {40002, 40003} and kw.get("raise_on_io_error"):
                    raise OSError(errno_mod.EIO, "cmdline unreadable")
                return real_read_cmd(pid, **kw)

            mp.setattr(os, "kill", _kill_denied)
            mp.setattr(turbo_freeze, "_read_proc_cmdline_args", _cmd_fail)
            # Explicit-PID path: same-UID 40002 with cmdline EIO + PermissionError MUST raise.
            with pytest.raises(FreezeIdentityMismatchError, match="40002"):
                _discover_device_pids(
                    "phone", ps_pids=[40001, 40002], proc_root=proc_perm, expected_uuid=udid_a
                )
            # Scan path: same-UID 40002 with cmdline EIO + PermissionError MUST raise.
            with pytest.raises(FreezeIdentityMismatchError, match="40002"):
                _discover_device_pids(
                    "phone", ps_pids=[], proc_root=proc_perm, expected_uuid=udid_a
                )
            # Verified foreign UID (40003) skips cleanly on both explicit-PID and scan paths.
            assert _discover_device_pids(
                "phone", ps_pids=[40001, 40003], proc_root=proc_foreign, expected_uuid=udid_a
            ) == [(40001, 1111)]
            assert _discover_device_pids(
                "phone", ps_pids=[], proc_root=proc_foreign, expected_uuid=udid_a
            ) == [(40001, 1111)]

    # --- 2. r4923265777 (freeze.py:1546): Explicit ps_pids status/stat OSError + unrelated
    # cmdline + live kill(0) must fail closed under UUID pin ---
    proc_unmatched = tmp_path / "proc-unmatched"
    _mk_proc(proc_unmatched, 41001, start=1111, env=f"SIMULATOR_UDID={udid_a}\x00".encode())
    p_unmatched = _mk_proc(
        proc_unmatched,
        41002,
        start=2222,
        cmdline=b"/usr/bin/sleep\x0060\x00",
    )
    real_sysfs = turbo_freeze._read_bounded_sysfs_text

    def _fail_41002_status(path: Path, **kw: Any) -> str | None:
        if path in {p_unmatched / "status", p_unmatched / "stat"}:
            if kw.get("raise_on_io_error"):
                raise OSError(errno_mod.EACCES, "status/stat denied")
            return None
        return real_sysfs(path, **kw)

    with monkeypatch.context() as mp:
        mp.setattr(os, "kill", lambda pid, sig: None)
        mp.setattr(turbo_freeze, "_read_bounded_sysfs_text", _fail_41002_status)
        with pytest.raises(FreezeIdentityMismatchError, match="41002"):
            _discover_device_pids(
                "phone",
                ps_pids=[41001, 41002],
                proc_root=proc_unmatched,
                expected_uuid=udid_a,
            )
        # Unpinned remains best-effort.
        assert _discover_device_pids("phone", ps_pids=[41001, 41002], proc_root=proc_unmatched) == [
            (41001, 1111)
        ]

    # --- 3. PRRT_kwDOWLcHvc7EKjNC: Post-freeze membership & stopped-state verification ---
    def _run_membership_case(case: str) -> None:
        case_dir = tmp_path / f"member-{case}"
        paths = SimboxPaths(home=case_dir / "home")
        folder_a = case_dir / "device-a64-phone"
        (folder_a / "data").mkdir(parents=True)
        (folder_a / "sim.env").write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")
        proc_dir = case_dir / "proc"
        _mk_proc(proc_dir, 42001, start=100, env=f"SIMULATOR_UDID={udid_a}\x00".encode())

        clock = [0.0]
        sig_log: list[tuple[int, int]] = []
        fd_map: dict[int, tuple[int, int]] = {}

        def _open_pidfd(pid: int, _uid: int, st: int, **_kw: Any) -> int:
            fd = os.open(os.devnull, os.O_RDONLY)
            fd_map[fd] = (pid, st)
            return fd

        def _send_sig(fd: int, sig: int, *_a: Any) -> None:
            pid, st = fd_map[fd]
            sig_log.append((pid, int(sig)))
            if case == "not_stopped" and sig == signal_mod.SIGSTOP:
                return  # Simulate externally resumed / never-stopped PID (stat remains 'S').
            state_ch = "T" if sig == signal_mod.SIGSTOP else "S"
            (proc_dir / str(pid) / "stat").write_text(
                f"{pid} (x86sim) {state_ch} " + " ".join(["0"] * 18) + f" {st} 0 0\n"
            )
            if sig != signal_mod.SIGSTOP or case == "all_stopped":
                return
            if pid == 42002 and case == "interrupt":
                raise KeyboardInterrupt
            if pid == 42002 and case == "deadline":
                clock[0] += 1.0
            if pid == 42001 or case == "storm":
                _mk_proc(
                    proc_dir,
                    pid + 1,
                    start=st + 100,
                    state="T" if case == "already_stopped" else "S",
                    env=f"SIMULATOR_UDID={udid_a}\x00".encode(),
                )
                if case in {"unknown", "mismatch"}:
                    # One unverified sibling must veto the entire batch, including 42002.
                    env = (
                        b"PATH=/bin\x00"
                        if case == "unknown"
                        else b"SIMULATOR_UDID=22222222-aaaa-4bbb-8ccc-222222222222\x00"
                    )
                    _mk_proc(proc_dir, 42003, start=300, env=env)
                elif case == "late_helper_no_name":
                    (proc_dir / "42002/cmdline").write_bytes(
                        b"/usr/bin/launchd_sim\x00--bootstrap\x00"
                    )

        client = NativeTurboClient(
            paths=paths,
            list_devices_fn=lambda: [
                {"name": "phone", "id": folder_a.name, "path": str(folder_a), "state": "Running"}
            ],
        )
        with monkeypatch.context() as mp:
            mp.setattr(os, "kill", lambda pid, sig: None)
            mp.setattr(turbo_pool, "_open_verified_pidfd", _open_pidfd)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _send_sig, raising=False)
            mp.setattr(client, "ps", lambda *_a, **_kw: {})
            # Keep the retry-count and deadline cases independent of filesystem latency.
            if case in {"storm", "deadline"}:
                mp.setattr(turbo_pool.time, "monotonic", lambda: clock[0])
            state_file = paths.native_freeze_dir / "phone.json"
            if case in {"all_stopped", "late_sibling", "late_helper_no_name"}:
                rec = client.freeze_device(
                    "phone",
                    proc_root=proc_dir,
                    expected_uuid=udid_a,
                    exclusive_cgroup=False,
                )
                expected = (
                    ((42001, 100),) if case == "all_stopped" else ((42001, 100), (42002, 200))
                )
                assert rec.device_uuid == udid_a
                assert rec.pids == expected
                assert json.loads(state_file.read_text()) == rec.to_dict()
                assert sig_log == [(pid, signal_mod.SIGSTOP) for pid, _ in expected]
            else:
                error = KeyboardInterrupt if case == "interrupt" else FreezeIdentityMismatchError
                pattern = {
                    "storm": "unstopped",
                    "deadline": "deadline",
                    "unknown": "42003",
                    "mismatch": "42003",
                }.get(case)
                with pytest.raises(error, match=pattern):
                    client.freeze_device(
                        "phone",
                        proc_root=proc_dir,
                        expected_uuid=udid_a,
                        exclusive_cgroup=False,
                        timeout=0.05 if case == "not_stopped" else 30.0,
                    )
                stopped = [42001]
                if case in {"storm", "interrupt", "deadline"}:
                    stopped.append(42002)
                if case == "storm":
                    stopped.append(42003)
                assert sig_log == [(pid, signal_mod.SIGSTOP) for pid in stopped] + [
                    (pid, signal_mod.SIGCONT) for pid in stopped
                ]
                assert not state_file.exists()

    for mcase in (
        "late_sibling",
        "late_helper_no_name",
        "already_stopped",
        "not_stopped",
        "all_stopped",
        "unknown",
        "mismatch",
        "storm",
        "interrupt",
        "deadline",
    ):
        _run_membership_case(mcase)

    # 3d. Pinned cgroup_v2 freeze also fails and rolls back if an unstopped sibling spawns outside.
    cg_case = tmp_path / "member-cgroup"
    cg_paths = SimboxPaths(home=cg_case / "home")
    cg_folder = cg_case / "device-a64-phone"
    (cg_folder / "data").mkdir(parents=True)
    (cg_folder / "sim.env").write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")
    cg_proc = cg_case / "proc"
    cg_root = cg_case / "cgroup"
    cg_leaf = cg_root / "simbox" / "x86sim-phone"
    cg_leaf.mkdir(parents=True)
    (cg_leaf / "cgroup.procs").write_text("43001\n", encoding="utf-8")
    (cg_leaf / "cgroup.freeze").write_text("0\n", encoding="utf-8")
    (cg_leaf / "cgroup.events").write_text("populated 1\nfrozen 1\n", encoding="utf-8")
    p_cg1 = _mk_proc(cg_proc, 43001, start=301, env=f"SIMULATOR_UDID={udid_a}\x00".encode())
    (p_cg1 / "cgroup").write_text("0::/simbox/x86sim-phone\n", encoding="utf-8")
    real_write_cg = turbo_pool._write_cgroup_freeze_value

    def _write_cg_then_spawn(freeze_file: Path, value: str, **kw: Any) -> tuple[int, int]:
        res = real_write_cg(freeze_file, value, **kw)
        if value == "1":
            p_cg2 = _mk_proc(cg_proc, 43002, start=302, env=f"SIMULATOR_UDID={udid_a}\x00".encode())
            (p_cg2 / "cgroup").write_text("0::/simbox/other\n", encoding="utf-8")
        return res

    cg_client = NativeTurboClient(
        paths=cg_paths,
        list_devices_fn=lambda: [
            {"name": "phone", "id": cg_folder.name, "path": str(cg_folder), "state": "Running"}
        ],
    )
    with monkeypatch.context() as mp:
        mp.setattr(os, "kill", lambda pid, sig: None)
        mp.setattr(turbo_pool, "_write_cgroup_freeze_value", _write_cg_then_spawn)
        mp.setattr(cg_client, "ps", lambda *_a, **_kw: {})
        with pytest.raises(FreezeIdentityMismatchError, match="unstopped"):
            cg_client.freeze_device(
                "phone",
                proc_root=cg_proc,
                cgroup_root=cg_root,
                expected_uuid=udid_a,
                exclusive_cgroup=True,
                timeout=0.5,
            )
    assert (cg_leaf / "cgroup.freeze").read_text(encoding="utf-8").strip() == "0"
    assert not (cg_paths.native_freeze_dir / "phone.json").exists()

    # 3e. Nitpick #2: A PID ALREADY in record.pids moves out of the frozen cgroup after
    # the freeze write while another member remains inside -> generic PID-set check passes,
    # verify_cgroup_frozen_membership() rejects the move, and rollback writes "0".
    cg_move = tmp_path / "member-cgroup-move"
    cg_move_paths = SimboxPaths(home=cg_move / "home")
    cg_move_folder = cg_move / "device-a64-phone"
    (cg_move_folder / "data").mkdir(parents=True)
    (cg_move_folder / "sim.env").write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")
    cg_move_proc = cg_move / "proc"
    cg_move_root = cg_move / "cgroup"
    cg_move_leaf = cg_move_root / "simbox" / "x86sim-phone"
    cg_move_leaf.mkdir(parents=True)
    (cg_move_leaf / "cgroup.procs").write_text("43101\n43102\n", encoding="utf-8")
    (cg_move_leaf / "cgroup.freeze").write_text("0\n", encoding="utf-8")
    (cg_move_leaf / "cgroup.events").write_text("populated 1\nfrozen 1\n", encoding="utf-8")
    p_mv1 = _mk_proc(cg_move_proc, 43101, start=311, env=f"SIMULATOR_UDID={udid_a}\x00".encode())
    p_mv2 = _mk_proc(cg_move_proc, 43102, start=312, env=f"SIMULATOR_UDID={udid_a}\x00".encode())
    (p_mv1 / "cgroup").write_text("0::/simbox/x86sim-phone\n", encoding="utf-8")
    (p_mv2 / "cgroup").write_text("0::/simbox/x86sim-phone\n", encoding="utf-8")

    def _write_cg_then_move(freeze_file: Path, value: str, **kw: Any) -> tuple[int, int]:
        res = real_write_cg(freeze_file, value, **kw)
        if value == "1":
            (cg_move_leaf / "cgroup.procs").write_text("43101\n", encoding="utf-8")
            (p_mv2 / "cgroup").write_text("0::/simbox/other\n", encoding="utf-8")
        return res

    cg_move_client = NativeTurboClient(
        paths=cg_move_paths,
        list_devices_fn=lambda: [
            {
                "name": "phone",
                "id": cg_move_folder.name,
                "path": str(cg_move_folder),
                "state": "Running",
            }
        ],
    )
    with monkeypatch.context() as mp:
        mp.setattr(os, "kill", lambda pid, sig: None)
        mp.setattr(turbo_pool, "_write_cgroup_freeze_value", _write_cg_then_move)
        mp.setattr(cg_move_client, "ps", lambda *_a, **_kw: {})
        with pytest.raises(FreezeIdentityMismatchError, match="moved out of frozen cgroup"):
            cg_move_client.freeze_device(
                "phone",
                proc_root=cg_move_proc,
                cgroup_root=cg_move_root,
                expected_uuid=udid_a,
                exclusive_cgroup=True,
                timeout=0.5,
            )
    assert (cg_move_leaf / "cgroup.freeze").read_text(encoding="utf-8").strip() == "0"
    assert not (cg_move_paths.native_freeze_dir / "phone.json").exists()

    # --- 4. Outside #1 (pool.py:1291): Record each PID before sending SIGSTOP ---
    for ki_case in ("rollback_ok", "rollback_fails", "esrch_skips"):
        ki_paths = SimboxPaths(home=tmp_path / f"early-ki-{ki_case}")
        ki_signals: list[tuple[int, int]] = []
        ki_fds: dict[int, int] = {}

        def _ki_open(pid: int, *_a: Any, _fds: dict[int, int] = ki_fds, **_kw: Any) -> int:
            fd = os.open(os.devnull, os.O_RDONLY)
            _fds[fd] = pid
            return fd

        def _ki_send(
            fd: int,
            sig: int,
            *_a: Any,
            _case: str = ki_case,
            _fds: dict[int, int] = ki_fds,
            _sigs: list[tuple[int, int]] = ki_signals,
        ) -> None:
            pid = _fds[fd]
            _sigs.append((pid, int(sig)))
            if pid == 50002 and sig == signal_mod.SIGSTOP:
                if _case == "esrch_skips":
                    raise ProcessLookupError(errno_mod.ESRCH, "already exited")
                # Kernel accepted SIGSTOP for 50002, then KeyboardInterrupt fires before return.
                raise KeyboardInterrupt("interrupted right after SIGSTOP delivery")
            if pid == 50002 and sig == signal_mod.SIGCONT and _case == "rollback_fails":
                raise OSError(errno_mod.EIO, "cannot resume 50002")

        ki_client = NativeTurboClient(paths=ki_paths, list_devices_fn=lambda: [])
        state_file = ki_paths.native_freeze_dir / "phone.json"
        with monkeypatch.context() as mp:
            mp.setattr(
                turbo_pool,
                "_discover_device_pids",
                lambda *_a, **_kw: [(50001, 501), (50002, 502)],
            )
            mp.setattr(turbo_pool, "_open_verified_pidfd", _ki_open)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _ki_send, raising=False)
            mp.setattr(ki_client, "ps", lambda *_a, **_kw: {})
            if ki_case == "esrch_skips":
                rec = ki_client.freeze_device("phone", exclusive_cgroup=False)
                assert rec.pids == ((50001, 501),)
                assert ki_signals == [
                    (50001, int(signal_mod.SIGSTOP)),
                    (50002, int(signal_mod.SIGSTOP)),
                ]
            elif ki_case == "rollback_ok":
                with pytest.raises(KeyboardInterrupt, match="after SIGSTOP"):
                    ki_client.freeze_device("phone", exclusive_cgroup=False)
                assert (50001, int(signal_mod.SIGCONT)) in ki_signals
                assert (50002, int(signal_mod.SIGCONT)) in ki_signals
                assert not state_file.exists()
            else:
                with pytest.raises(KeyboardInterrupt, match="after SIGSTOP"):
                    ki_client.freeze_device("phone", exclusive_cgroup=False)
                assert (50001, int(signal_mod.SIGCONT)) in ki_signals
                assert (50002, int(signal_mod.SIGCONT)) in ki_signals
                assert state_file.exists()
                saved = json.loads(state_file.read_text(encoding="utf-8"))
                assert saved.get("device_uuid") is None
                assert saved["pids"] == [{"pid": 50002, "starttime": 502}]


def test_round77_ps_bound_helpers_post_probe_membership_and_continuous_recovery_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R77 PRRT_kwDOWLcHvc7ELDQl, PRRT_kwDOWLcHvc7ELDQs, & Outside #1:
    1. UUID-pinned discovery uses generation-bound ps evidence for helpers lacking a name
       marker or env UUID in both explicit-PID and scan passes, refuses unverified or
       reused reported helpers, and preserves unpinned name matching.
    2. Final process membership verification runs AFTER the final inventory probe so a
       verified process spawned during the inventory probe is included in the freeze.
    3. One continuous recovery scope spans the first freeze effect through provisional
       save and pidfd cleanup (both SIGSTOP and cgroup_v2), so interrupts during pidfd
       close or between cgroup freeze and provisional save roll back or persist recovery."""
    import errno as errno_mod
    import signal as signal_mod

    import simbox.turbo.pool as turbo_pool
    from simbox.turbo.freeze import (
        FreezeIdentityMismatchError,
        _discover_device_pids,
    )

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    my_uid = os.geteuid()
    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)

    def _mk_proc(
        root: Path,
        pid: int,
        *,
        start: int = 100,
        state: str = "S",
        cmdline: bytes = b"/usr/bin/x86sim\x00--device\x00device-a64-phone\x00",
        env: bytes | None = None,
    ) -> Path:
        pdir = root / str(pid)
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "status").write_text(
            f"Name:\tx86sim\nUid:\t{my_uid}\t{my_uid}\t{my_uid}\t{my_uid}\n"
        )
        (pdir / "stat").write_text(
            f"{pid} (x86sim) {state} " + " ".join(["0"] * 18) + f" {start} 0 0\n"
        )
        (pdir / "cmdline").write_bytes(cmdline)
        if env is not None:
            (pdir / "environ").write_bytes(env)
        return pdir

    # --- 1. PRRT_kwDOWLcHvc7ELDQl: Generation-bound ps evidence for name-less helpers ---
    proc_ps = tmp_path / "proc-ps-helper"
    _mk_proc(proc_ps, 51001, start=101, env=f"SIMULATOR_UDID={udid_a}\x00".encode())
    _mk_proc(
        proc_ps,
        51002,
        start=202,
        cmdline=b"/usr/bin/launchd_sim\x00--bootstrap\x00",
        env=b"PATH=/usr/bin\x00",
    )
    with monkeypatch.context() as mp:
        mp.setattr(os, "kill", lambda pid, sig: None)
        # Explicit ps_pids + matching ps generation map discovers BOTH 51001 and 51002.
        assert _discover_device_pids(
            "phone",
            ps_pids=[51001, 51002],
            proc_root=proc_ps,
            expected_uuid=udid_a,
            ps_uuid_bound_pids={51002: 202},
        ) == [(51001, 101), (51002, 202)]
        # Scan-only pass ALSO discovers 51002 using ps_uuid_bound_pids + starttime.
        assert _discover_device_pids(
            "phone",
            ps_pids=[],
            proc_root=proc_ps,
            expected_uuid=udid_a,
            ps_uuid_bound_pids={51002: 202},
        ) == [(51001, 101), (51002, 202)]
        # Unverified reported helper (no ps_uuid_bound_pids, no env UUID) MUST refuse.
        with pytest.raises(FreezeIdentityMismatchError, match="51002"):
            _discover_device_pids(
                "phone",
                ps_pids=[51001, 51002],
                proc_root=proc_ps,
                expected_uuid=udid_a,
                ps_uuid_bound_pids={},
            )
        # Reused PID (stale starttime 999 != 202) MUST refuse in both explicit and scan passes.
        with pytest.raises(FreezeIdentityMismatchError, match="51002"):
            _discover_device_pids(
                "phone",
                ps_pids=[51001, 51002],
                proc_root=proc_ps,
                expected_uuid=udid_a,
                ps_uuid_bound_pids={51002: 999},
            )
        with pytest.raises(FreezeIdentityMismatchError, match="51002"):
            _discover_device_pids(
                "phone",
                ps_pids=[],
                proc_root=proc_ps,
                expected_uuid=udid_a,
                ps_uuid_bound_pids={51002: 999},
            )
        # Unpinned discovery preserves name-based matching (excludes name-less launchd_sim).
        assert _discover_device_pids("phone", ps_pids=[51001, 51002], proc_root=proc_ps) == [
            (51001, 101)
        ]

    # --- 2. PRRT_kwDOWLcHvc7ELDQs: Membership verification runs AFTER final inventory probe ---
    for probe_case in ("spawn_during_probe", "stable"):
        p_dir = tmp_path / f"post-probe-{probe_case}"
        paths = SimboxPaths(home=p_dir / "home")
        folder_a = p_dir / "device-a64-phone"
        (folder_a / "data").mkdir(parents=True)
        (folder_a / "sim.env").write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")
        proc_dir = p_dir / "proc"
        _mk_proc(proc_dir, 52001, start=101, env=f"SIMULATOR_UDID={udid_a}\x00".encode())

        sig_log: list[tuple[int, int]] = []
        fd_map: dict[int, tuple[int, int]] = {}
        list_calls = [0]

        def _open_p(
            pid: int, _uid: int, st: int, _fm: dict[int, tuple[int, int]] = fd_map, **_kw: Any
        ) -> int:
            fd = os.open(os.devnull, os.O_RDONLY)
            _fm[fd] = (pid, st)
            return fd

        def _send_p(
            fd: int,
            sig: int,
            *_a: Any,
            _fm: dict[int, tuple[int, int]] = fd_map,
            _sl: list[tuple[int, int]] = sig_log,
            _pd: Path = proc_dir,
        ) -> None:
            pid, st = _fm[fd]
            _sl.append((pid, int(sig)))
            state_ch = "T" if sig == signal_mod.SIGSTOP else "S"
            (_pd / str(pid) / "stat").write_text(
                f"{pid} (x86sim) {state_ch} " + " ".join(["0"] * 18) + f" {st} 0 0\n"
            )

        def _list_devs(
            _lc: list[int] = list_calls,
            _case: str = probe_case,
            _pd: Path = proc_dir,
            _fa: Path = folder_a,
            _sl: list[tuple[int, int]] = sig_log,
        ) -> list[dict[str, Any]]:
            _lc[0] += 1
            # On the final post-freeze inventory probe (after SIGSTOP), spawn a late member.
            if _case == "spawn_during_probe" and _sl and not (_pd / "52002").exists():
                _mk_proc(
                    _pd,
                    52002,
                    start=202,
                    cmdline=b"/usr/bin/launchd_sim\x00--bootstrap\x00",
                    env=b"PATH=/usr/bin\x00",
                )
            return [{"name": "phone", "id": _fa.name, "path": str(_fa), "state": "Running"}]

        def _ps_devs(*_a: Any, _pd: Path = proc_dir, **_kw: Any) -> dict[str, Any]:
            procs = [{"linux_pid": 52001, "name": "x86sim"}]
            if (_pd / "52002").exists():
                procs.append({"linux_pid": 52002, "name": "launchd_sim"})
            return {"udid": udid_a, "processes": procs}

        client = NativeTurboClient(paths=paths, list_devices_fn=_list_devs)
        with monkeypatch.context() as mp:
            mp.setattr(os, "kill", lambda pid, sig: None)
            mp.setattr(turbo_pool, "_discover_device_pids", _discover_device_pids)
            mp.setattr(turbo_pool, "_open_verified_pidfd", _open_p)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _send_p, raising=False)
            mp.setattr(client, "ps", _ps_devs)
            rec = client.freeze_device(
                "phone",
                proc_root=proc_dir,
                expected_uuid=udid_a,
                exclusive_cgroup=False,
                timeout=0.5,
            )
            assert rec.device_uuid == udid_a
            expected = ((52001, 101),) if probe_case == "stable" else ((52001, 101), (52002, 202))
            assert rec.pids == expected
            assert sig_log == [(pid, signal_mod.SIGSTOP) for pid, _ in expected]

    # --- 3. Outside #1 (pool.py:1508-1511) & R78/R79: Continuous recovery scope across
    # handle close (both pre-close interruption and completed-close + fd-reuse interruption) ---
    import fcntl as fcntl_mod

    import simbox.turbo.freeze as turbo_freeze_mod

    for close_timing in ("pre_close", "after_close_reused"):
        close_paths = SimboxPaths(home=tmp_path / f"ki-close-{close_timing}")
        close_sigs: list[tuple[int, int]] = []
        close_fds: dict[int, int] = {}
        live_target_fds: set[int] = set()
        initial_fds: list[int] = []
        initial_close_counts: dict[int, int] = {}
        rollback_opened = [False]
        real_close = os.close
        real_defer = turbo_freeze_mod._defer_sigint
        raised_close_ki = [False]
        reused_fd_box: list[int] = []

        def _open_close(
            pid: int,
            *_a: Any,
            _cf: dict[int, int] = close_fds,
            _live: set[int] = live_target_fds,
            _init: list[int] = initial_fds,
            _counts: dict[int, int] = initial_close_counts,
            _rb: list[bool] = rollback_opened,
            **_kw: Any,
        ) -> int:
            fd = os.open(os.devnull, os.O_RDONLY)
            _cf[fd] = pid
            _live.add(fd)
            if len(_init) < 2:
                _init.append(fd)
                _counts[fd] = 0
            else:
                _rb[0] = True
            return fd

        def _send_close(
            fd: int,
            sig: int,
            *_a: Any,
            _cf: dict[int, int] = close_fds,
            _cs: list[tuple[int, int]] = close_sigs,
        ) -> None:
            _cs.append((_cf[fd], int(sig)))

        @contextlib.contextmanager
        def _ki_pre_close_defer(
            _orig: Any = real_defer,
            _rb: list[bool] = rollback_opened,
            _raised: list[bool] = raised_close_ki,
            _init: list[int] = initial_fds,
        ) -> Iterator[None]:
            if not _rb[0] and len(_init) == 2 and not _raised[0]:
                _raised[0] = True
                raise KeyboardInterrupt("interrupted during pidfd close")
            with _orig():
                yield

        def _ki_on_pidfd_close(
            fd: int,
            *,
            _timing: str = close_timing,
            _live: set[int] = live_target_fds,
            _init: list[int] = initial_fds,
            _counts: dict[int, int] = initial_close_counts,
            _rb: list[bool] = rollback_opened,
            _rc: Any = real_close,
            _raised: list[bool] = raised_close_ki,
            _reused: list[int] = reused_fd_box,
        ) -> None:
            if _timing == "after_close_reused" and not _rb[0] and fd in _init and not _raised[0]:
                _raised[0] = True
                _counts[fd] += 1
                _live.discard(fd)
                _rc(fd)
                # Simulate another thread immediately reusing the released fd number.
                new_fd = os.open(os.devnull, os.O_RDONLY)
                _reused.append(new_fd)
                raise KeyboardInterrupt("interrupted during pidfd close")
            if not _rb[0] and fd in _init:
                _counts[fd] += 1
            _live.discard(fd)
            _rc(fd)

        close_client = NativeTurboClient(paths=close_paths, list_devices_fn=lambda: [])
        orig_rb = close_client._rollback_freeze

        def _spy_rb(
            *a: Any, _orig: Any = orig_rb, _rb: list[bool] = rollback_opened, **kw: Any
        ) -> None:
            _rb[0] = True
            _orig(*a, **kw)

        try:
            with monkeypatch.context() as mp:
                mp.setattr(
                    turbo_pool,
                    "_discover_device_pids",
                    lambda *_a, **_kw: [(53001, 301), (53002, 302)],
                )
                mp.setattr(turbo_pool, "_open_verified_pidfd", _open_close)
                mp.setattr(turbo_pool.signal, "pidfd_send_signal", _send_close, raising=False)
                mp.setattr(close_client, "ps", lambda *_a, **_kw: {})
                mp.setattr(close_client, "_rollback_freeze", _spy_rb)
                mp.setattr(turbo_pool.os, "close", _ki_on_pidfd_close)
                if close_timing == "pre_close":
                    mp.setattr(turbo_freeze_mod, "_defer_sigint", _ki_pre_close_defer)
                with pytest.raises(KeyboardInterrupt, match="interrupted during pidfd close"):
                    close_client.freeze_device("phone", exclusive_cgroup=False)
            assert (53001, int(signal_mod.SIGCONT)) in close_sigs
            assert (53002, int(signal_mod.SIGCONT)) in close_sigs
            assert not (close_paths.native_freeze_dir / "phone.json").exists()
            # Both initial pidfds were closed once during cleanup (no leak, no double-close)
            # and all rollback pidfds were also closed before exit.
            assert len(initial_fds) == 2
            assert live_target_fds == set()
            assert all(count == 1 for count in initial_close_counts.values())
            if close_timing == "after_close_reused":
                assert len(reused_fd_box) == 1
                reused_fd = reused_fd_box[0]
                assert reused_fd in initial_fds
                # The reused descriptor owned by another thread must still be open!
                assert fcntl_mod.fcntl(reused_fd, fcntl_mod.F_GETFD) >= 0
                for fd in initial_fds:
                    if fd != reused_fd:
                        with pytest.raises(OSError, match=r"\S") as fd_err:
                            fcntl_mod.fcntl(fd, fcntl_mod.F_GETFD)
                        assert fd_err.value.errno == errno_mod.EBADF
            else:
                for fd in initial_fds:
                    with pytest.raises(OSError, match=r"\S") as fd_err:
                        fcntl_mod.fcntl(fd, fcntl_mod.F_GETFD)
                    assert fd_err.value.errno == errno_mod.EBADF
        finally:
            for rfd in reused_fd_box:
                with contextlib.suppress(OSError):
                    real_close(rfd)

    # 3b. cgroup_v2: KeyboardInterrupt after _write_cgroup_freeze_value returns and before
    # provisional save completes reverts cgroup.freeze to "0" (or preserves recovery record
    # if reverting fails).
    for cg_revert_fails in (False, True):
        cg_ki_dir = tmp_path / f"ki-cg-{cg_revert_fails}"
        cg_ki_paths = SimboxPaths(home=cg_ki_dir / "home")
        cg_ki_proc = cg_ki_dir / "proc"
        cg_ki_root = cg_ki_dir / "cgroup"
        cg_ki_leaf = cg_ki_root / "simbox" / "x86sim-phone"
        cg_ki_leaf.mkdir(parents=True)
        (cg_ki_leaf / "cgroup.procs").write_text("54001\n", encoding="utf-8")
        (cg_ki_leaf / "cgroup.freeze").write_text("0\n", encoding="utf-8")
        (cg_ki_leaf / "cgroup.events").write_text("populated 1\nfrozen 1\n", encoding="utf-8")
        p_cki = _mk_proc(cg_ki_proc, 54001, start=401)
        (p_cki / "cgroup").write_text("0::/simbox/x86sim-phone\n", encoding="utf-8")

        real_atomic_write = turbo_pool.atomic_write_json
        real_write_cg = turbo_pool._write_cgroup_freeze_value
        write_calls = [0]

        def _ki_first_write(
            path: Path, payload: Any, _wc: list[int] = write_calls, _rw: Any = real_atomic_write
        ) -> None:
            _wc[0] += 1
            if _wc[0] == 1:
                raise KeyboardInterrupt("interrupted before provisional cgroup save")
            _rw(path, payload)

        def _write_cg_maybe_fail_revert(
            freeze_file: Path,
            value: str,
            _fail: bool = cg_revert_fails,
            _rcg: Any = real_write_cg,
            **kw: Any,
        ) -> tuple[int, int]:
            if value == "0" and _fail:
                raise OSError(errno_mod.EIO, "revert denied")
            return _rcg(freeze_file, value, **kw)

        cg_ki_client = NativeTurboClient(paths=cg_ki_paths, list_devices_fn=lambda: [])
        with monkeypatch.context() as mp:
            mp.setattr(turbo_pool, "atomic_write_json", _ki_first_write)
            mp.setattr(turbo_pool, "_write_cgroup_freeze_value", _write_cg_maybe_fail_revert)
            mp.setattr(cg_ki_client, "ps", lambda *_a, **_kw: {})
            with pytest.raises(KeyboardInterrupt, match="provisional cgroup save"):
                cg_ki_client.freeze_device(
                    "phone",
                    proc_root=cg_ki_proc,
                    cgroup_root=cg_ki_root,
                    exclusive_cgroup=True,
                )
        state_file = cg_ki_paths.native_freeze_dir / "phone.json"
        if cg_revert_fails:
            assert (cg_ki_leaf / "cgroup.freeze").read_text(encoding="utf-8").strip() == "1"
            assert state_file.exists()
            saved_cg = json.loads(state_file.read_text(encoding="utf-8"))
            assert saved_cg["method"] == "cgroup_v2"
            assert saved_cg.get("device_uuid") is None
        else:
            assert (cg_ki_leaf / "cgroup.freeze").read_text(encoding="utf-8").strip() == "0"
            assert not state_file.exists()


def test_round78_fd_cleanup_cgroup_single_scope_and_refreeze_stopped_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R78 PRRT_kwDOWLcHvc7ELbq1, PRRT_kwDOWLcHvc7ELbq7, PRRT_kwDOWLcHvc7ELbrC, & Additional #1:
    1. _write_cgroup_freeze_value keeps write, wait, and handle cleanup in one recovery scope,
       populates out_identity before writing, closes both descriptors once even when the first
       close is interrupted (before or after syscall), and either reverts or raises
       CgroupFreezeUncertainError with (cg_dev, cg_ino).
    2. Failed-signal pidfd cleanup branches in freeze_device close every descriptor once even
       if interrupted before close, without leaking any retained handles.
    3. _refreeze_resumed_pids_best_effort confirms stopped state (T/t) or confirmed exit
       within a bounded wait before returning True; a PID that stays running (S) retains the
       thaw intent and reports thaw_left_running=True across both partial-resume and unlink
       rollback paths."""
    import errno as errno_mod
    import fcntl as fcntl_mod
    import signal as signal_mod

    import simbox.turbo.freeze as turbo_freeze
    import simbox.turbo.pool as turbo_pool
    from simbox.turbo.freeze import (
        CgroupFreezeUncertainError,
        FrozenDeviceRecord,
        thaw_intent_paths,
        write_cgroup_freeze_value,
    )

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    my_uid = os.geteuid()
    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)

    def _mk_proc(root: Path, pid: int, *, start: int, state: str = "T") -> Path:
        pdir = root / str(pid)
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "status").write_text(
            f"Name:\tx86sim\nUid:\t{my_uid}\t{my_uid}\t{my_uid}\t{my_uid}\n"
        )
        (pdir / "stat").write_text(
            f"{pid} (x86sim) {state} " + " ".join(["0"] * 18) + f" {start} 0 0\n"
        )
        (pdir / "cmdline").write_bytes(b"/usr/bin/x86sim\x00--device\x00device-a64-phone\x00")
        (pdir / "environ").write_bytes(f"SIMULATOR_UDID={udid_a}\x00".encode())
        return pdir

    # --- 1a. PRRT_kwDOWLcHvc7ELbq1 & R79 PRRT_kwDOWLcHvc7ELuiS: Cgroup descriptor close
    # interrupted (pre-close & completed-close + reuse) reverts to "0" via identity-bound
    # reopen when rollback succeeds, and raises CgroupFreezeUncertainError when rollback fails ---
    for close_timing in ("pre_close", "after_close_reused"):
        for revert_fails in (False, True):
            cg_dir = tmp_path / f"cg-close-{close_timing}-{revert_fails}"
            cg_root = cg_dir / "cgroup"
            cg_leaf = cg_root / "simbox" / "x86sim-phone"
            cg_leaf.mkdir(parents=True)
            (cg_leaf / "cgroup.procs").write_text("60001\n", encoding="utf-8")
            (cg_leaf / "cgroup.freeze").write_text("0\n", encoding="utf-8")
            (cg_leaf / "cgroup.events").write_text("populated 1\nfrozen 1\n", encoding="utf-8")

            real_open_handles = turbo_freeze._open_dedicated_cgroup_handles
            real_close = os.close
            real_os_write_cg = os.write
            real_defer_cg = turbo_freeze._defer_sigint
            initial_cg_fds: list[int] = []
            live_cg_fds: set[int] = set()
            all_opened_cg_fds: list[int] = []
            closed_cg_fds: list[int] = []
            interrupted_once = [False]
            in_close_phase = [False]
            reused_cg_fd_box: list[int] = []

            def _spy_open_handles(
                *a: Any,
                _orig: Any = real_open_handles,
                _init: list[int] = initial_cg_fds,
                _live: set[int] = live_cg_fds,
                _all: list[int] = all_opened_cg_fds,
                **kw: Any,
            ) -> tuple[int, int, int, int]:
                ffd, dfd, dev, ino = _orig(*a, **kw)
                if not _init:
                    _init.extend([dfd, ffd])
                _live.update([dfd, ffd])
                _all.extend([dfd, ffd])
                return ffd, dfd, dev, ino

            def _spy_write_cg(
                fd: int,
                data: bytes,
                *,
                _rw: Any = real_os_write_cg,
                _phase: list[bool] = in_close_phase,
                _fail: bool = revert_fails,
            ) -> int:
                if data == b"1\n":
                    res = int(_rw(fd, data))
                    _phase[0] = True
                    return res
                if data == b"0\n" and _fail:
                    raise OSError(errno_mod.EIO, "reopened cgroup revert denied")
                return int(_rw(fd, data))

            @contextlib.contextmanager
            def _ki_pre_close_cg_defer(
                _orig: Any = real_defer_cg,
                _phase: list[bool] = in_close_phase,
                _done: list[bool] = interrupted_once,
            ) -> Iterator[None]:
                if _phase[0] and not _done[0]:
                    _done[0] = True
                    raise KeyboardInterrupt("interrupted closing cgroup descriptor")
                with _orig():
                    yield

            def _ki_close_cg(
                fd: int,
                *,
                _timing: str = close_timing,
                _init: list[int] = initial_cg_fds,
                _live: set[int] = live_cg_fds,
                _closed: list[int] = closed_cg_fds,
                _rc: Any = real_close,
                _done: list[bool] = interrupted_once,
                _reused: list[int] = reused_cg_fd_box,
            ) -> None:
                if _timing == "after_close_reused" and fd in _init and not _done[0]:
                    _done[0] = True
                    _live.discard(fd)
                    _closed.append(fd)
                    _rc(fd)
                    _reused.append(os.open(os.devnull, os.O_RDONLY))
                    raise KeyboardInterrupt("interrupted closing cgroup descriptor")
                if fd in _live:
                    _live.discard(fd)
                    _closed.append(fd)
                _rc(fd)

            out_id: list[tuple[int, int]] = []
            try:
                with monkeypatch.context() as mp:
                    mp.setattr(turbo_freeze, "_open_dedicated_cgroup_handles", _spy_open_handles)
                    mp.setattr(os, "write", _spy_write_cg)
                    mp.setattr(os, "close", _ki_close_cg)
                    if close_timing == "pre_close":
                        mp.setattr(turbo_freeze, "_defer_sigint", _ki_pre_close_cg_defer)
                    if revert_fails:
                        with pytest.raises(CgroupFreezeUncertainError) as unc_info:
                            write_cgroup_freeze_value(
                                cg_leaf / "cgroup.freeze",
                                "1",
                                device_name="phone",
                                cgroup_root=cg_root,
                                allowed_pids=frozenset({60001}),
                                wait_frozen_timeout=0.5,
                                out_identity=out_id,
                            )
                        assert isinstance(unc_info.value.cause, KeyboardInterrupt)
                        assert out_id == [(unc_info.value.cgroup_dev, unc_info.value.cgroup_ino)]
                        cg_val = (cg_leaf / "cgroup.freeze").read_text(encoding="utf-8").strip()
                        assert cg_val == "1"
                    else:
                        with pytest.raises(KeyboardInterrupt, match="closing cgroup descriptor"):
                            write_cgroup_freeze_value(
                                cg_leaf / "cgroup.freeze",
                                "1",
                                device_name="phone",
                                cgroup_root=cg_root,
                                allowed_pids=frozenset({60001}),
                                wait_frozen_timeout=0.5,
                                out_identity=out_id,
                            )
                        cg_val = (cg_leaf / "cgroup.freeze").read_text(encoding="utf-8").strip()
                        assert cg_val == "0"
                        assert out_id == []
                assert live_cg_fds == set()
                assert len(closed_cg_fds) == len(all_opened_cg_fds) == 4
                if close_timing == "after_close_reused":
                    assert len(reused_cg_fd_box) == 1
                    reused_fd = reused_cg_fd_box[0]
                    assert reused_fd in initial_cg_fds
                    assert fcntl_mod.fcntl(reused_fd, fcntl_mod.F_GETFD) >= 0
                    for fd in set(all_opened_cg_fds):
                        if fd != reused_fd:
                            with pytest.raises(OSError, match=r"\S") as fd_err:
                                fcntl_mod.fcntl(fd, fcntl_mod.F_GETFD)
                            assert fd_err.value.errno == errno_mod.EBADF
                else:
                    for fd in set(all_opened_cg_fds):
                        with pytest.raises(OSError, match=r"\S") as fd_err:
                            fcntl_mod.fcntl(fd, fcntl_mod.F_GETFD)
                        assert fd_err.value.errno == errno_mod.EBADF
            finally:
                for rfd in reused_cg_fd_box:
                    with contextlib.suppress(OSError):
                        real_close(rfd)

    # --- 1b. Additional #1: Single recovery scope across os.write(b"1\n") -> wait -> close ---
    for revert_ok in (True, False):
        cg_w_dir = tmp_path / f"cg-write-ki-{revert_ok}"
        cg_w_root = cg_w_dir / "cgroup"
        cg_w_leaf = cg_w_root / "simbox" / "x86sim-phone"
        cg_w_leaf.mkdir(parents=True)
        (cg_w_leaf / "cgroup.procs").write_text("60002\n", encoding="utf-8")
        (cg_w_leaf / "cgroup.freeze").write_text("0\n", encoding="utf-8")
        (cg_w_leaf / "cgroup.events").write_text("populated 1\nfrozen 1\n", encoding="utf-8")

        real_os_write = os.write
        write_seen = [0]

        def _write_ki_after_one(
            fd: int,
            data: bytes,
            *,
            _rev_ok: bool = revert_ok,
            _rw: Any = real_os_write,
            _seen: list[int] = write_seen,
        ) -> int:
            if data == b"1\n":
                _seen[0] += 1
                _rw(fd, data)
                raise KeyboardInterrupt("ctrl-c immediately after freeze write")
            if data == b"0\n" and not _rev_ok:
                raise OSError(errno_mod.EIO, "revert write failed")
            return int(_rw(fd, data))

        out_id_w: list[tuple[int, int]] = []
        with monkeypatch.context() as mp:
            mp.setattr(os, "write", _write_ki_after_one)
            if revert_ok:
                with pytest.raises(KeyboardInterrupt, match="after freeze write"):
                    write_cgroup_freeze_value(
                        cg_w_leaf / "cgroup.freeze",
                        "1",
                        device_name="phone",
                        cgroup_root=cg_w_root,
                        allowed_pids=frozenset({60002}),
                        wait_frozen_timeout=0.5,
                        out_identity=out_id_w,
                    )
                assert (cg_w_leaf / "cgroup.freeze").read_text(encoding="utf-8").strip() == "0"
                assert out_id_w == []
            else:
                with pytest.raises(CgroupFreezeUncertainError) as unc_w:
                    write_cgroup_freeze_value(
                        cg_w_leaf / "cgroup.freeze",
                        "1",
                        device_name="phone",
                        cgroup_root=cg_w_root,
                        allowed_pids=frozenset({60002}),
                        wait_frozen_timeout=0.5,
                        out_identity=out_id_w,
                    )
                assert isinstance(unc_w.value.cause, KeyboardInterrupt)
                assert (cg_w_leaf / "cgroup.freeze").read_text(encoding="utf-8").strip() == "1"
                assert out_id_w == [(unc_w.value.cgroup_dev, unc_w.value.cgroup_ino)]

    # --- 2. PRRT_kwDOWLcHvc7ELbrC & R79: Failed-signal cleanup interrupted (pre-close &
    # completed-close + reuse) closes all owned handles without touching reused descriptors ---
    for fs_timing in ("pre_close", "after_close_reused"):
        fs_paths = SimboxPaths(home=tmp_path / f"failed-sig-ki-close-{fs_timing}")
        fs_opened: list[int] = []
        fs_closed: list[int] = []
        fs_fds: dict[int, int] = {}
        fs_sigs: list[tuple[int, int]] = []
        fs_raised = [False]
        fs_reused: list[int] = []
        real_close_fs = os.close
        real_defer_fs = turbo_freeze._defer_sigint

        def _fs_open(
            pid: int,
            *_a: Any,
            _fds: dict[int, int] = fs_fds,
            _opened: list[int] = fs_opened,
            **_kw: Any,
        ) -> int:
            fd = os.open(os.devnull, os.O_RDONLY)
            _fds[fd] = pid
            _opened.append(fd)
            return fd

        def _fs_send(
            fd: int,
            sig: int,
            *_a: Any,
            _fds: dict[int, int] = fs_fds,
            _sigs: list[tuple[int, int]] = fs_sigs,
        ) -> None:
            pid = _fds[fd]
            _sigs.append((pid, int(sig)))
            if pid == 61002 and sig == signal_mod.SIGSTOP:
                raise ProcessLookupError(errno_mod.ESRCH, "second pid exited")

        @contextlib.contextmanager
        def _fs_defer(
            _orig: Any = real_defer_fs,
            _raised: list[bool] = fs_raised,
            _opened: list[int] = fs_opened,
        ) -> Iterator[None]:
            if len(_opened) == 2 and not _raised[0]:
                _raised[0] = True
                raise KeyboardInterrupt("interrupted before closing failed-signal pidfd")
            with _orig():
                yield

        def _fs_close(
            fd: int,
            *,
            _timing: str = fs_timing,
            _fds: dict[int, int] = fs_fds,
            _opened: list[int] = fs_opened,
            _closed: list[int] = fs_closed,
            _raised: list[bool] = fs_raised,
            _reused: list[int] = fs_reused,
            _rc: Any = real_close_fs,
        ) -> None:
            if (
                _timing == "after_close_reused"
                and fd in _fds
                and _fds[fd] == 61002
                and not _raised[0]
            ):
                _raised[0] = True
                _closed.append(fd)
                _rc(fd)
                _reused.append(os.open(os.devnull, os.O_RDONLY))
                raise KeyboardInterrupt("interrupted before closing failed-signal pidfd")
            if fd in _opened:
                _closed.append(fd)
            _rc(fd)

        fs_client = NativeTurboClient(paths=fs_paths, list_devices_fn=lambda: [])
        try:
            with monkeypatch.context() as mp:
                mp.setattr(
                    turbo_pool,
                    "_discover_device_pids",
                    lambda *_a, **_kw: [(61001, 601), (61002, 602)],
                )
                mp.setattr(turbo_pool, "_open_verified_pidfd", _fs_open)
                mp.setattr(turbo_pool.signal, "pidfd_send_signal", _fs_send, raising=False)
                mp.setattr(fs_client, "ps", lambda *_a, **_kw: {})
                mp.setattr(os, "close", _fs_close)
                if fs_timing == "pre_close":
                    mp.setattr(turbo_freeze, "_defer_sigint", _fs_defer)
                with pytest.raises(KeyboardInterrupt, match="closing failed-signal pidfd"):
                    fs_client.freeze_device("phone", exclusive_cgroup=False)
            assert (61001, int(signal_mod.SIGCONT)) in fs_sigs
            assert len(fs_closed) == len(fs_opened) == 2
            assert sorted(fs_closed) == sorted(fs_opened)
            if fs_timing == "after_close_reused":
                assert len(fs_reused) == 1
                assert fcntl_mod.fcntl(fs_reused[0], fcntl_mod.F_GETFD) >= 0
                for fd in fs_opened:
                    if fd != fs_reused[0]:
                        with pytest.raises(OSError, match=r"\S") as fd_err:
                            fcntl_mod.fcntl(fd, fcntl_mod.F_GETFD)
                        assert fd_err.value.errno == errno_mod.EBADF
            else:
                for fd in fs_opened:
                    with pytest.raises(OSError, match=r"\S") as fd_err:
                        fcntl_mod.fcntl(fd, fcntl_mod.F_GETFD)
                    assert fd_err.value.errno == errno_mod.EBADF
        finally:
            for rfd in fs_reused:
                with contextlib.suppress(OSError):
                    real_close_fs(rfd)

    # --- 3. PRRT_kwDOWLcHvc7ELbq7: Thaw rollback confirms stopped state before retiring intent ---
    # 3a. Partial-resume rollback: SIGSTOP delivered to PID 1, but PID 1 stays running ('S') vs
    # transitions to stopped ('T').
    for enters_stopped in (False, True):
        pr_dir = tmp_path / f"refreeze-partial-{enters_stopped}"
        pr_paths = SimboxPaths(home=pr_dir / "home")
        pr_paths.native_freeze_dir.mkdir(parents=True, exist_ok=True)
        pr_proc = pr_dir / "proc"
        _mk_proc(pr_proc, 62001, start=701, state="T")
        _mk_proc(pr_proc, 62002, start=702, state="T")
        rec_pr = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at="2026-12-15T00:00:00+00:00",
            cgroup_freeze_file=None,
            pids=((62001, 701), (62002, 702)),
            device_uuid=udid_a,
        )
        (pr_paths.native_freeze_dir / "phone.json").write_text(
            json.dumps(rec_pr.to_dict()), encoding="utf-8"
        )
        pr_fds: dict[int, tuple[int, int]] = {}

        def _pr_open(
            pid: int,
            _uid: int,
            st: int,
            *_a: Any,
            _m: dict[int, tuple[int, int]] = pr_fds,
            **_kw: Any,
        ) -> int:
            fd = os.open(os.devnull, os.O_RDONLY)
            _m[fd] = (pid, st)
            return fd

        def _pr_send(
            fd: int,
            sig: int,
            *_a: Any,
            _m: dict[int, tuple[int, int]] = pr_fds,
            _proc: Path = pr_proc,
            _stops: bool = enters_stopped,
        ) -> None:
            pid, st = _m[fd]
            if pid == 62002 and sig == signal_mod.SIGCONT:
                raise PermissionError(errno_mod.EPERM, "pid 2 resume denied")
            if sig == signal_mod.SIGCONT:
                (_proc / str(pid) / "stat").write_text(
                    f"{pid} (x86sim) S " + " ".join(["0"] * 18) + f" {st} 0 0\n"
                )
            elif sig == signal_mod.SIGSTOP and _stops:
                (_proc / str(pid) / "stat").write_text(
                    f"{pid} (x86sim) T " + " ".join(["0"] * 18) + f" {st} 0 0\n"
                )

        real_refreeze = turbo_pool._refreeze_resumed_pids_best_effort
        pr_client = NativeTurboClient(paths=pr_paths, list_devices_fn=lambda: [])
        with monkeypatch.context() as mp:
            mp.setattr(os, "kill", lambda pid, sig: None)
            mp.setattr(turbo_pool, "_open_verified_pidfd", _pr_open)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _pr_send, raising=False)
            mp.setattr(
                turbo_pool,
                "_refreeze_resumed_pids_best_effort",
                lambda *a, _rr=real_refreeze, **kw: _rr(*a, wait_stopped_timeout=0.04, **kw),
            )
            with pytest.raises(IphoneBridgeError) as thaw_err:
                pr_client.thaw_device("phone", proc_root=pr_proc)
        intents_pr = [
            p for p in thaw_intent_paths(pr_paths.native_freeze_dir, "phone") if p.exists()
        ]
        if enters_stopped:
            assert pr_client.last_thaw_left_running is False
            assert getattr(thaw_err.value, "thaw_left_running", None) is False
            assert not intents_pr
        else:
            assert pr_client.last_thaw_left_running is True
            assert getattr(thaw_err.value, "thaw_left_running", None) is True
            assert intents_pr

    # 3b. Unlink/invalidation rollback: PID stays running ('S') vs stops ('T') vs exits (ESRCH).
    for unlink_mode in ("still_running", "stopped", "exited", "interrupted_cleanup"):
        ul_dir = tmp_path / f"refreeze-unlink-{unlink_mode}"
        ul_paths = SimboxPaths(home=ul_dir / "home")
        ul_paths.native_freeze_dir.mkdir(parents=True, exist_ok=True)
        ul_proc = ul_dir / "proc"
        _mk_proc(ul_proc, 63001, start=801, state="T")
        rec_ul = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at="2026-12-15T00:00:00+00:00",
            cgroup_freeze_file=None,
            pids=((63001, 801),),
            device_uuid=udid_a,
        )
        ul_state = ul_paths.native_freeze_dir / "phone.json"
        ul_state.write_text(json.dumps(rec_ul.to_dict()), encoding="utf-8")
        ul_fds: dict[int, tuple[int, int]] = {}
        ul_exited = [False]

        def _ul_open(
            pid: int,
            _uid: int,
            st: int,
            *_a: Any,
            _m: dict[int, tuple[int, int]] = ul_fds,
            **_kw: Any,
        ) -> int:
            fd = os.open(os.devnull, os.O_RDONLY)
            _m[fd] = (pid, st)
            return fd

        def _ul_send(
            fd: int,
            sig: int,
            *_a: Any,
            _m: dict[int, tuple[int, int]] = ul_fds,
            _proc: Path = ul_proc,
            _mode: str = unlink_mode,
            _ex: list[bool] = ul_exited,
        ) -> None:
            pid, st = _m[fd]
            if sig == signal_mod.SIGCONT:
                (_proc / str(pid) / "stat").write_text(
                    f"{pid} (x86sim) S " + " ".join(["0"] * 18) + f" {st} 0 0\n"
                )
            elif sig == signal_mod.SIGSTOP:
                if _mode in {"stopped", "interrupted_cleanup"}:
                    (_proc / str(pid) / "stat").write_text(
                        f"{pid} (x86sim) T " + " ".join(["0"] * 18) + f" {st} 0 0\n"
                    )
                elif _mode == "exited":
                    (_proc / str(pid) / "stat").unlink()
                    _ex[0] = True

        def _ul_kill(pid: int, sig: int, *, _ex: list[bool] = ul_exited) -> None:
            assert sig == 0
            if pid == 63001 and _ex[0]:
                raise ProcessLookupError(errno_mod.ESRCH, "exited")

        orig_unlink = Path.unlink

        def _deny_ul_state(
            self_p: Path,
            *a: Any,
            _st: Path = ul_state,
            _orig: Any = orig_unlink,
            _mode: str = unlink_mode,
            **kw: Any,
        ) -> None:
            if self_p == _st:
                raise PermissionError(errno_mod.EACCES, "cannot unlink state")
            if _mode == "interrupted_cleanup" and self_p in thaw_intent_paths(_st.parent, "phone"):
                raise KeyboardInterrupt
            _orig(self_p, *a, **kw)

        real_refreeze_ul = turbo_pool._refreeze_resumed_pids_best_effort
        ul_client = NativeTurboClient(paths=ul_paths, list_devices_fn=lambda: [])
        with monkeypatch.context() as mp:
            mp.setattr(os, "kill", _ul_kill)
            mp.setattr(turbo_pool, "_open_verified_pidfd", _ul_open)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _ul_send, raising=False)
            mp.setattr(Path, "unlink", _deny_ul_state)
            mp.setattr(
                turbo_pool,
                "_finalize_in_place_invalidation",
                lambda *_a, **_kw: ("intact", PermissionError(errno_mod.EACCES, "read-only")),
            )
            mp.setattr(
                turbo_pool,
                "_refreeze_resumed_pids_best_effort",
                lambda *a, _rr=real_refreeze_ul, **kw: _rr(*a, wait_stopped_timeout=0.04, **kw),
            )
            if unlink_mode == "interrupted_cleanup":
                with pytest.raises(KeyboardInterrupt) as interrupted:
                    ul_client.thaw_device("phone", proc_root=ul_proc)
                assert getattr(interrupted.value, "thaw_left_running", None) is False
                assert ul_client.last_thaw_left_running is False
                continue
            with pytest.raises(IphoneBridgeError) as ul_err:
                ul_client.thaw_device("phone", proc_root=ul_proc)
        intents_ul = [
            p for p in thaw_intent_paths(ul_paths.native_freeze_dir, "phone") if p.exists()
        ]
        if unlink_mode == "still_running":
            assert ul_client.last_thaw_left_running is True
            assert getattr(ul_err.value, "thaw_left_running", None) is True
            assert "may still be running" in str(ul_err.value)
            assert intents_ul
        else:
            assert ul_client.last_thaw_left_running is False
            assert getattr(ul_err.value, "thaw_left_running", None) is False
            assert "device was re-frozen" in str(ul_err.value)
            assert not intents_ul


def test_round79_fd_reuse_cgroup_rollback_uncertain_save_and_refreeze_safety(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R79 PRRT_kwDOWLcHvc7ELuiN, PRRT_kwDOWLcHvc7ELuiS, PRRT_kwDOWLcHvc7ELuiX,
    PRRT_kwDOWLcHvc7ELuib, and PRRT_kwDOWLcHvc7ELuif:
    1. Real sibling-thread SIGINT + immediate fd reuse across all three close helpers never
       closes the sibling thread's reused fd, drains all remaining owned fds, restores SIGINT
       state cleanly, and propagates KeyboardInterrupt.
    2. Cgroup rollback after close interruption refuses to write '0' to a replaced cgroup
       (different inode) and raises CgroupFreezeUncertainError with original (dev, ino).
    3. KeyboardInterrupt before/during uncertain recovery record save in freeze_device still
       retains cgroup identity and routes through _rollback_freeze (reverts or persists recovery).
    4. KeyboardInterrupt intercepted by close_fd_slots() inside _refreeze_resumed_pids_best_effort
       propagates with the original thaw failure in __context__, preserves thaw intent, and keeps
       last_thaw_left_running=True across both partial-resume and unlink rollback paths.
    5. _refreeze_resumed_pids_best_effort rejects mid-confirmation resume of an earlier PID,
       refuses unserialized freeze_dir=None confirmation, and concurrent thaw_device calls are
       strictly serialized by .freeze.lock."""
    import errno as errno_mod
    import shutil as shutil_mod
    import signal as signal_mod
    import sys as sys_mod
    import threading as threading_mod

    import simbox.turbo.freeze as turbo_freeze
    import simbox.turbo.pool as turbo_pool
    from simbox.turbo.freeze import (
        CgroupFreezeUncertainError,
        FrozenDeviceRecord,
        thaw_intent_paths,
        write_cgroup_freeze_value,
    )

    udid_a = "22222222-aaaa-4bbb-8ccc-222222222222"
    my_uid = os.geteuid()
    real_close = os.close

    # --- 1. PRRT_kwDOWLcHvc7ELuiN, R82 Additional #1, & R83 Outside #4: Real sibling-thread
    # SIGINT + exact fd reuse across all 3 helpers in an isolated -E subprocess ---
    src_root = str(Path(turbo_freeze.__file__).resolve().parents[2])
    sub_script = """
import contextlib, errno, fcntl, os, signal, sys, threading
sys.path.insert(0, sys.argv[1])
from simbox.turbo.freeze import (
    close_fd_slots,
    close_tracked_handles,
    pop_and_close_last_handle,
)

def _require(cond, msg):
    if not cond:
        raise RuntimeError(msg)

signal.signal(signal.SIGINT, signal.default_int_handler)
if hasattr(signal, "pthread_sigmask"):
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGINT})
real_close = os.close

for helper_kind in ("fd_slots", "tracked_handles", "pop_last"):
    fd0 = os.open(os.devnull, os.O_RDONLY)
    fd1 = os.open(os.devnull, os.O_RDONLY)
    owned_fds = {fd0, fd1}
    reused_holder = []
    reused_owned = set()
    sib_ready = threading.Event()
    sib_go = threading.Event()
    sib_done = threading.Event()

    def _sibling_worker():
        sib_ready.set()
        sib_go.wait(timeout=5.0)
        new_fd = os.open(os.devnull, os.O_RDONLY)
        reused_holder.append(new_fd)
        reused_owned.add(new_fd)
        os.kill(os.getpid(), signal.SIGINT)
        sib_done.set()

    sib = threading.Thread(target=_sibling_worker, daemon=True)
    sib.start()
    _require(sib_ready.wait(timeout=5.0), "sibling thread did not start")

    target_first = fd0 if helper_kind == "fd_slots" else fd1
    triggered = [False]

    def _close_and_trigger(fd):
        owned_fds.discard(fd)
        real_close(fd)
        if fd == target_first and not triggered[0]:
            triggered[0] = True
            sib_go.set()
            _require(sib_done.wait(timeout=5.0), "sibling thread did not finish")

    try:
        if helper_kind == "fd_slots":
            slots = [fd0, fd1]
            exc = close_fd_slots(slots, closer=_close_and_trigger)
            _require(isinstance(exc, KeyboardInterrupt), f"expected KeyboardInterrupt, got {exc!r}")
            _require(slots == [-1, -1], f"expected cleared slots, got {slots!r}")
        elif helper_kind == "tracked_handles":
            handles = [(1001, 11, fd0), (1002, 12, fd1)]
            raised = False
            try:
                close_tracked_handles(handles, closer=_close_and_trigger)
            except KeyboardInterrupt:
                raised = True
            _require(raised and handles == [], f"tracked_handles mismatch: raised={raised}")
        else:
            handles = [(1001, 11, fd0), (1002, 12, fd1)]
            raised = False
            try:
                pop_and_close_last_handle(handles, closer=_close_and_trigger)
            except KeyboardInterrupt:
                raised = True
            _require(
                raised and handles == [(1001, 11, fd0)],
                f"pop_last mismatch: raised={raised}, handles={handles!r}",
            )
            _require(fcntl.fcntl(fd0, fcntl.F_GETFD) >= 0, "fd0 unexpectedly closed")
            owned_fds.discard(fd0)
            real_close(fd0)
        sib.join(timeout=5.0)
        _require(len(reused_holder) == 1, f"expected 1 reused fd, got {reused_holder!r}")
        reused_fd = reused_holder[0]
        _require(
            reused_fd == target_first,
            f"expected exact fd reuse {target_first}, got {reused_fd}",
        )
        _require(fcntl.fcntl(reused_fd, fcntl.F_GETFD) >= 0, "reused_fd unexpectedly closed")
        if helper_kind != "pop_last":
            other_fd = fd1 if target_first == fd0 else fd0
            try:
                fcntl.fcntl(other_fd, fcntl.F_GETFD)
                raise RuntimeError("other_fd unexpectedly still open")
            except OSError as other_err:
                _require(other_err.errno == errno.EBADF, f"unexpected errno {other_err.errno}")
        _require(
            signal.getsignal(signal.SIGINT) is signal.default_int_handler,
            "SIGINT handler was not restored",
        )
        if hasattr(signal, "pthread_sigmask"):
            _require(
                signal.SIGINT not in signal.pthread_sigmask(signal.SIG_BLOCK, set()),
                "SIGINT remained blocked",
            )
    finally:
        for rfd in list(reused_owned):
            reused_owned.discard(rfd)
            with contextlib.suppress(OSError):
                real_close(rfd)
        for fd in list(owned_fds):
            owned_fds.discard(fd)
            with contextlib.suppress(OSError):
                real_close(fd)
"""
    sub_env = {"LC_ALL": "C"}
    sub_res = subprocess.run(
        [sys_mod.executable, "-I", "-S", "-O", "-c", sub_script, src_root],
        env=sub_env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert sub_res.returncode == 0, f"isolated reuse subprocess failed: {sub_res.stderr}"

    # Isolate synthetic PIDs from test runner PID/PPID for cgroup and pool fixtures below
    # (kept below Case 1 so the isolated subprocess uses a real process PID).
    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)

    # --- 2. PRRT_kwDOWLcHvc7ELuiS: Close-interrupted cgroup rollback refuses replaced inode ---
    rep_dir = tmp_path / "cg-close-replaced-inode"
    rep_root = rep_dir / "cgroup"
    rep_leaf = rep_root / "simbox" / "x86sim-phone"
    rep_leaf.mkdir(parents=True)
    (rep_leaf / "cgroup.procs").write_text("70001\n", encoding="utf-8")
    (rep_leaf / "cgroup.freeze").write_text("0\n", encoding="utf-8")
    (rep_leaf / "cgroup.events").write_text("populated 1\nfrozen 1\n", encoding="utf-8")
    orig_st = os.stat(rep_leaf)

    rep_real_open = turbo_freeze._open_dedicated_cgroup_handles
    rep_init_fds: list[int] = []
    rep_swapped = [False]

    def _rep_spy_open(*a: Any, **kw: Any) -> tuple[int, int, int, int]:
        ffd, dfd, dev, ino = rep_real_open(*a, **kw)
        if not rep_init_fds:
            rep_init_fds.extend([dfd, ffd])
        return ffd, dfd, dev, ino

    def _rep_close_and_swap(fd: int) -> None:
        real_close(fd)
        if fd in rep_init_fds and not rep_swapped[0]:
            rep_swapped[0] = True
            # Replace the cgroup leaf directory with a different inode containing "1\n".
            backup = rep_root / "simbox" / "x86sim-phone-old"
            rep_leaf.rename(backup)
            rep_leaf.mkdir()
            (rep_leaf / "cgroup.procs").write_text("70001\n", encoding="utf-8")
            (rep_leaf / "cgroup.freeze").write_text("1\n", encoding="utf-8")
            (rep_leaf / "cgroup.events").write_text("populated 1\nfrozen 1\n", encoding="utf-8")
            shutil_mod.rmtree(backup)
            raise KeyboardInterrupt("interrupted during close after cgroup swap")

    rep_out_id: list[tuple[int, int]] = []
    with monkeypatch.context() as mp:
        mp.setattr(turbo_freeze, "_open_dedicated_cgroup_handles", _rep_spy_open)
        mp.setattr(os, "close", _rep_close_and_swap)
        # Replaced inode raises _CgroupGoneError inside _try_revert_freeze: original cgroup is
        # gone (so KeyboardInterrupt propagates directly and out_identity is cleared), while the
        # replacement cgroup is strictly refused and left untouched ("1").
        with pytest.raises(KeyboardInterrupt, match="after cgroup swap"):
            write_cgroup_freeze_value(
                rep_leaf / "cgroup.freeze",
                "1",
                device_name="phone",
                cgroup_root=rep_root,
                allowed_pids=frozenset({70001}),
                wait_frozen_timeout=0.5,
                out_identity=rep_out_id,
            )
    assert rep_out_id == []
    # Replacement cgroup must NOT have been unfrozen by the stale rollback.
    assert (rep_leaf / "cgroup.freeze").read_text(encoding="utf-8").strip() == "1"
    # Verify original stat was captured so we know identity actually changed.
    assert (os.stat(rep_leaf).st_dev, os.stat(rep_leaf).st_ino) != (orig_st.st_dev, orig_st.st_ino)

    def _mk_proc(root: Path, pid: int, *, start: int, state: str = "T") -> Path:
        pdir = root / str(pid)
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "status").write_text(
            f"Name:\tx86sim\nUid:\t{my_uid}\t{my_uid}\t{my_uid}\t{my_uid}\n"
        )
        (pdir / "stat").write_text(
            f"{pid} (x86sim) {state} " + " ".join(["0"] * 18) + f" {start} 0 0\n"
        )
        (pdir / "cmdline").write_bytes(b"/usr/bin/x86sim\x00--device\x00device-a64-phone\x00")
        (pdir / "environ").write_bytes(f"SIMULATOR_UDID={udid_a}\x00".encode())
        return pdir

    # --- 3. PRRT_kwDOWLcHvc7ELuif (Major): Interrupt during uncertain recovery save ---
    for outer_revert_fails in (False, True):
        unc_dir = tmp_path / f"uncertain-save-ki-{outer_revert_fails}"
        unc_paths = SimboxPaths(home=unc_dir / "home")
        unc_proc = unc_dir / "proc"
        unc_root = unc_dir / "cgroup"
        unc_leaf = unc_root / "simbox" / "x86sim-phone"
        unc_leaf.mkdir(parents=True)
        (unc_leaf / "cgroup.procs").write_text("71001\n", encoding="utf-8")
        (unc_leaf / "cgroup.freeze").write_text("0\n", encoding="utf-8")
        (unc_leaf / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="utf-8")
        p_unc = _mk_proc(unc_proc, 71001, start=711, state="S")
        (p_unc / "cgroup").write_text("0::/simbox/x86sim-phone\n", encoding="utf-8")
        leaf_st = os.stat(unc_leaf)

        real_atomic_unc = turbo_pool.atomic_write_json
        real_write_cg_unc = turbo_pool._write_cgroup_freeze_value
        save_attempts = [0]
        revert_attempts = [0]

        def _ki_first_unc_save(
            path: Path,
            payload: Any,
            *,
            _sa: list[int] = save_attempts,
            _raw: Any = real_atomic_unc,
        ) -> None:
            _sa[0] += 1
            if _sa[0] == 1:
                raise KeyboardInterrupt("interrupted saving uncertain recovery record")
            _raw(path, payload)

        def _unc_write_cg(
            freeze_file: Path,
            value: str,
            *,
            _fail_outer: bool = outer_revert_fails,
            _ra: list[int] = revert_attempts,
            _rcg: Any = real_write_cg_unc,
            _st: Any = leaf_st,
            **kw: Any,
        ) -> tuple[int, int]:
            if value == "1":
                freeze_file.write_text("1\n", encoding="utf-8")
                if isinstance(kw.get("out_identity"), list):
                    kw["out_identity"].append((_st.st_dev, _st.st_ino))
                raise CgroupFreezeUncertainError(
                    "timeout and initial revert failed",
                    cgroup_dev=_st.st_dev,
                    cgroup_ino=_st.st_ino,
                )
            _ra[0] += 1
            if _fail_outer:
                raise OSError(errno_mod.EIO, "outer rollback revert denied")
            return _rcg(freeze_file, value, **kw)

        unc_client = NativeTurboClient(paths=unc_paths, list_devices_fn=lambda: [])
        with monkeypatch.context() as mp:
            mp.setattr(turbo_pool, "atomic_write_json", _ki_first_unc_save)
            mp.setattr(turbo_pool, "_write_cgroup_freeze_value", _unc_write_cg)
            mp.setattr(unc_client, "ps", lambda *_a, **_kw: {})
            with pytest.raises(KeyboardInterrupt, match="uncertain recovery record"):
                unc_client.freeze_device(
                    "phone",
                    proc_root=unc_proc,
                    cgroup_root=unc_root,
                    exclusive_cgroup=True,
                )
        unc_state = unc_paths.native_freeze_dir / "phone.json"
        assert revert_attempts[0] == 1
        if outer_revert_fails:
            assert (unc_leaf / "cgroup.freeze").read_text(encoding="utf-8").strip() == "1"
            assert unc_state.exists()
            saved_unc = json.loads(unc_state.read_text(encoding="utf-8"))
            assert saved_unc["cgroup_dev"] == leaf_st.st_dev
            assert saved_unc["cgroup_ino"] == leaf_st.st_ino
        else:
            assert (unc_leaf / "cgroup.freeze").read_text(encoding="utf-8").strip() == "0"
            assert not unc_state.exists()

    # --- 4. PRRT_kwDOWLcHvc7ELuiX: close_fd_slots() KI inside refreeze rollback propagates ---
    for rb_mode in ("partial_resume", "unlink_failed"):
        c_dir = tmp_path / f"refreeze-close-ki-{rb_mode}"
        c_paths = SimboxPaths(home=c_dir / "home")
        c_paths.native_freeze_dir.mkdir(parents=True, exist_ok=True)
        c_proc = c_dir / "proc"
        _mk_proc(c_proc, 72001, start=721, state="T")
        _mk_proc(c_proc, 72002, start=722, state="T")
        c_rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at="2026-12-15T00:00:00+00:00",
            cgroup_freeze_file=None,
            pids=((72001, 721), (72002, 722)) if rb_mode == "partial_resume" else ((72001, 721),),
            device_uuid=udid_a,
        )
        c_state = c_paths.native_freeze_dir / "phone.json"
        c_state.write_text(json.dumps(c_rec.to_dict()), encoding="utf-8")
        c_fds: dict[int, tuple[int, int]] = {}
        c_stopped_fds: set[int] = set()
        c_ki_fired = [False]
        orig_unlink_c = Path.unlink

        def _c_open(
            pid: int,
            _uid: int,
            st: int,
            *_a: Any,
            _m: dict[int, tuple[int, int]] = c_fds,
            **_kw: Any,
        ) -> int:
            fd = os.open(os.devnull, os.O_RDONLY)
            _m[fd] = (pid, st)
            return fd

        def _c_send(
            fd: int,
            sig: int,
            *_a: Any,
            _m: dict[int, tuple[int, int]] = c_fds,
            _proc: Path = c_proc,
            _mode: str = rb_mode,
            _sf: set[int] = c_stopped_fds,
        ) -> None:
            pid, st = _m[fd]
            if _mode == "partial_resume" and pid == 72002 and sig == signal_mod.SIGCONT:
                raise PermissionError(errno_mod.EPERM, "pid 2 resume denied")
            if sig == signal_mod.SIGCONT:
                (_proc / str(pid) / "stat").write_text(
                    f"{pid} (x86sim) S " + " ".join(["0"] * 18) + f" {st} 0 0\n"
                )
            elif sig == signal_mod.SIGSTOP:
                _sf.add(fd)
                (_proc / str(pid) / "stat").write_text(
                    f"{pid} (x86sim) T " + " ".join(["0"] * 18) + f" {st} 0 0\n"
                )

        def _c_close(
            fd: int,
            *,
            _sf: set[int] = c_stopped_fds,
            _fired: list[bool] = c_ki_fired,
            _rc: Any = real_close,
        ) -> None:
            _rc(fd)
            if fd in _sf and not _fired[0]:
                _fired[0] = True
                raise KeyboardInterrupt("cancelled closing refreeze pidfd")

        def _c_deny_unlink(
            self_p: Path, *a: Any, _st: Path = c_state, _orig: Any = orig_unlink_c, **kw: Any
        ) -> None:
            if self_p == _st:
                raise PermissionError(errno_mod.EACCES, "cannot unlink state")
            _orig(self_p, *a, **kw)

        c_client = NativeTurboClient(paths=c_paths, list_devices_fn=lambda: [])
        with monkeypatch.context() as mp:
            mp.setattr(os, "kill", lambda pid, sig: None)
            mp.setattr(turbo_pool, "_open_verified_pidfd", _c_open)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _c_send, raising=False)
            mp.setattr(os, "close", _c_close)
            if rb_mode == "unlink_failed":
                mp.setattr(Path, "unlink", _c_deny_unlink)
                mp.setattr(
                    turbo_pool,
                    "_finalize_in_place_invalidation",
                    lambda *_a, **_kw: ("intact", PermissionError(errno_mod.EACCES, "read-only")),
                )
            with pytest.raises(KeyboardInterrupt, match="refreeze pidfd") as ki_info:
                c_client.thaw_device("phone", proc_root=c_proc)
        assert c_ki_fired[0] is True
        if rb_mode == "partial_resume":
            assert isinstance(ki_info.value.__context__, IphoneBridgeError)
        else:
            assert isinstance(ki_info.value.__context__, PermissionError)
        assert c_client.last_thaw_left_running is True
        assert [p for p in thaw_intent_paths(c_paths.native_freeze_dir, "phone") if p.exists()]

    # --- 5a. PRRT_kwDOWLcHvc7ELuib: Earlier PID resumed between reading A and reading B ---
    r_dir = tmp_path / "refreeze-stale-read"
    r_paths = SimboxPaths(home=r_dir / "home")
    r_paths.native_freeze_dir.mkdir(parents=True, exist_ok=True)
    r_proc = r_dir / "proc"
    _mk_proc(r_proc, 73001, start=731, state="T")
    _mk_proc(r_proc, 73002, start=732, state="T")
    _mk_proc(r_proc, 73003, start=733, state="T")
    r_rec = FrozenDeviceRecord(
        device="phone",
        method="sigstop",
        frozen_at="2026-12-15T00:00:00+00:00",
        cgroup_freeze_file=None,
        pids=((73001, 731), (73002, 732), (73003, 733)),
        device_uuid=udid_a,
    )
    (r_paths.native_freeze_dir / "phone.json").write_text(
        json.dumps(r_rec.to_dict()), encoding="utf-8"
    )
    r_fds: dict[int, tuple[int, int]] = {}
    resumed_a_mid_confirm = [False]
    real_read_proc = turbo_pool.read_proc_uid_state_and_starttime

    def _r_open(pid: int, _uid: int, st: int, *_a: Any, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        r_fds[fd] = (pid, st)
        return fd

    def _r_send(fd: int, sig: int, *_a: Any) -> None:
        pid, st = r_fds[fd]
        if pid == 73003 and sig == signal_mod.SIGCONT:
            raise PermissionError(errno_mod.EPERM, "pid 3 resume denied")
        if sig == signal_mod.SIGCONT:
            (r_proc / str(pid) / "stat").write_text(
                f"{pid} (x86sim) S " + " ".join(["0"] * 18) + f" {st} 0 0\n"
            )
        elif sig == signal_mod.SIGSTOP:
            (r_proc / str(pid) / "stat").write_text(
                f"{pid} (x86sim) T " + " ".join(["0"] * 18) + f" {st} 0 0\n"
            )

    def _r_read_proc(pid: int, *a: Any, **kw: Any) -> tuple[int, str, int] | None:
        res = real_read_proc(pid, *a, **kw)
        # Simulate external SIGCONT to PID A right after PID A reads 'T' and before PID B is read.
        if pid == 73001 and res is not None and res[1] == "T" and not resumed_a_mid_confirm[0]:
            resumed_a_mid_confirm[0] = True
            (r_proc / "73001" / "stat").write_text(
                "73001 (x86sim) S " + " ".join(["0"] * 18) + " 731 0 0\n"
            )
        return res

    r_client = NativeTurboClient(paths=r_paths, list_devices_fn=lambda: [])
    with monkeypatch.context() as mp:
        mp.setattr(os, "kill", lambda pid, sig: None)
        mp.setattr(turbo_pool, "_open_verified_pidfd", _r_open)
        mp.setattr(turbo_pool.signal, "pidfd_send_signal", _r_send, raising=False)
        mp.setattr(turbo_pool, "read_proc_uid_state_and_starttime", _r_read_proc)
        with pytest.raises(IphoneBridgeError) as r_err:
            r_client.thaw_device("phone", proc_root=r_proc)
    assert resumed_a_mid_confirm[0] is True
    assert r_client.last_thaw_left_running is True
    assert getattr(r_err.value, "thaw_left_running", None) is True
    assert [p for p in thaw_intent_paths(r_paths.native_freeze_dir, "phone") if p.exists()]

    # --- 5b. Unserialized direct call without freeze_dir refuses to confirm True ---
    direct_fds: dict[int, tuple[int, int]] = {}
    with monkeypatch.context() as mp:
        mp.setattr(os, "kill", lambda pid, sig: None)
        mp.setattr(
            turbo_pool,
            "_open_verified_pidfd",
            lambda pid, _uid, st, **_kw: (
                (fd := os.open(os.devnull, os.O_RDONLY)),
                direct_fds.__setitem__(fd, (pid, st)),
            )[0],
        )
        mp.setattr(turbo_pool.signal, "pidfd_send_signal", lambda *_a: None, raising=False)
        assert (
            turbo_pool._refreeze_resumed_pids_best_effort(
                [(73002, 732)],
                clean_dev="phone",
                my_uid=my_uid,
                proc_root=r_proc,
                freeze_dir=None,
                wait_stopped_timeout=0.04,
            )
            is False
        )

    # --- 5c. Concurrent thaw_device calls on same freeze_dir are serialized by .freeze.lock ---
    s_dir = tmp_path / "thaw-lock-serial"
    s_paths = SimboxPaths(home=s_dir / "home")
    s_paths.native_freeze_dir.mkdir(parents=True, exist_ok=True)
    s_proc = s_dir / "proc"
    _mk_proc(s_proc, 74001, start=741, state="T")
    _mk_proc(s_proc, 74002, start=742, state="T")
    s_rec = FrozenDeviceRecord(
        device="phone",
        method="sigstop",
        frozen_at="2026-12-15T00:00:00+00:00",
        cgroup_freeze_file=None,
        pids=((74001, 741), (74002, 742)),
        device_uuid=udid_a,
    )
    (s_paths.native_freeze_dir / "phone.json").write_text(
        json.dumps(s_rec.to_dict()), encoding="utf-8"
    )
    s_events: list[str] = []
    s_lock = threading_mod.Lock()
    t1_in_refreeze = threading_mod.Event()
    t2_started = threading_mod.Event()
    t1_release_refreeze = threading_mod.Event()
    s_fds: dict[int, tuple[int, int]] = {}
    t1_failed_once = [False]
    real_refreeze_s = turbo_pool._refreeze_resumed_pids_best_effort

    def _s_open(pid: int, _uid: int, st: int, *_a: Any, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        with s_lock:
            s_fds[fd] = (pid, st)
        return fd

    def _s_send(fd: int, sig: int, *_a: Any) -> None:
        with s_lock:
            pid, st = s_fds[fd]
            if pid == 74002 and sig == signal_mod.SIGCONT and not t1_failed_once[0]:
                t1_failed_once[0] = True
                raise PermissionError(errno_mod.EPERM, "t1 pid 2 denied")
            s_events.append(f"{threading_mod.current_thread().name}:{pid}:{int(sig)}")
        if sig == signal_mod.SIGCONT:
            (s_proc / str(pid) / "stat").write_text(
                f"{pid} (x86sim) S " + " ".join(["0"] * 18) + f" {st} 0 0\n"
            )
        elif sig == signal_mod.SIGSTOP:
            (s_proc / str(pid) / "stat").write_text(
                f"{pid} (x86sim) T " + " ".join(["0"] * 18) + f" {st} 0 0\n"
            )

    def _s_refreeze(*a: Any, **kw: Any) -> bool:
        t1_in_refreeze.set()
        assert t2_started.wait(timeout=5.0)
        # Hold lock briefly so an unserialized thread 2 would definitely overlap here.
        t1_release_refreeze.wait(timeout=0.1)
        res = real_refreeze_s(*a, **kw)
        with s_lock:
            s_events.append(f"{threading_mod.current_thread().name}:refreeze_done:{res}")
        return res

    t1_exc: list[BaseException] = []
    t2_res: list[dict[str, Any]] = []

    def _run_t1() -> None:
        c1 = NativeTurboClient(paths=s_paths, list_devices_fn=lambda: [])
        try:
            c1.thaw_device("phone", proc_root=s_proc)
        except BaseException as exc:
            t1_exc.append(exc)

    def _run_t2() -> None:
        assert t1_in_refreeze.wait(timeout=5.0)
        t2_started.set()
        c2 = NativeTurboClient(paths=s_paths, list_devices_fn=lambda: [])
        t2_res.append(c2.thaw_device("phone", proc_root=s_proc))

    with monkeypatch.context() as mp:
        mp.setattr(os, "kill", lambda pid, sig: None)
        mp.setattr(turbo_pool, "_open_verified_pidfd", _s_open)
        mp.setattr(turbo_pool.signal, "pidfd_send_signal", _s_send, raising=False)
        mp.setattr(turbo_pool, "_refreeze_resumed_pids_best_effort", _s_refreeze)
        th1 = threading_mod.Thread(target=_run_t1, name="t1")
        th2 = threading_mod.Thread(target=_run_t2, name="t2")
        th1.start()
        th2.start()
        th1.join(timeout=10.0)
        th2.join(timeout=10.0)
    assert len(t1_exc) == 1 and isinstance(t1_exc[0], IphoneBridgeError)
    assert len(t2_res) == 1 and t2_res[0]["resumed_processes"] == 2
    t1_done_idx = s_events.index("t1:refreeze_done:True")
    t2_indices = [i for i, ev in enumerate(s_events) if ev.startswith("t2:")]
    assert t2_indices and all(i > t1_done_idx for i in t2_indices)


def test_round80_protected_drain_fallback_pidfd_acq_defer_and_rollback_cancel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R80 Additional #1, PRRT_kwDOWLcHvc7EMJzS, and PRRT_kwDOWLcHvc7EMJzX:
    1. _run_deferred_drain never runs an unprotected fallback after repeated _defer_sigint entry
       interrupts: the fallback runs under protected _defer_sigint_core(), and if even
       _defer_sigint_core() cannot enter, untouched descriptors stay owned rather than cleared.
    2. SIGINT delivered during _open_verified_pidfd across _refreeze_resumed_pids_best_effort,
       _resume_verified_pid, _thaw_record_best_effort, and freeze_device's initial SIGSTOP loop
       is deferred until the returned pidfd is registered, so cleanup closes it without leaking.
    3. Cancellation intercepted by close_fd_slots() inside _thaw_record_best_effort propagates
       through _rollback_freeze after finishing bookkeeping for already-resumed/remaining PIDs."""
    import errno as errno_mod
    import fcntl as fcntl_mod
    import signal as signal_mod

    import simbox.turbo.freeze as turbo_freeze
    import simbox.turbo.pool as turbo_pool
    from simbox.turbo.freeze import (
        FreezeIdentityMismatchError,
        FrozenDeviceRecord,
        close_fd_slots,
        close_tracked_handles,
        pop_and_close_last_handle,
        thaw_intent_paths,
    )

    real_close = os.close
    real_kill = os.kill
    real_pid = os.getpid()
    my_uid = os.geteuid()
    udid_a = "33333333-aaaa-4bbb-8ccc-333333333333"

    orig_sigint = signal_mod.getsignal(signal_mod.SIGINT)
    signal_mod.signal(signal_mod.SIGINT, signal_mod.default_int_handler)
    try:
        # --- 1a. Double _defer_sigint entry KI still runs protected _defer_sigint_core() ---
        for helper_kind in ("fd_slots", "tracked_handles", "pop_last"):
            fd_a = os.open(os.devnull, os.O_RDONLY)
            fd_b = os.open(os.devnull, os.O_RDONLY)
            owned = {fd_a, fd_b}
            handlers_seen: list[Any] = []
            entry_calls = [0]

            @contextlib.contextmanager
            def _always_fail_defer(_calls: list[int] = entry_calls) -> Iterator[None]:
                _calls[0] += 1
                raise KeyboardInterrupt(f"entry interrupt #{_calls[0]}")
                yield  # pragma: no cover

            def _spy_close(
                fd: int,
                *,
                _owned: set[int] = owned,
                _seen: list[Any] = handlers_seen,
            ) -> None:
                _seen.append(signal_mod.getsignal(signal_mod.SIGINT))
                _owned.discard(fd)
                real_close(fd)

            try:
                with monkeypatch.context() as mp:
                    mp.setattr(turbo_freeze, "_defer_sigint", _always_fail_defer)
                    if helper_kind == "fd_slots":
                        slots = [fd_a, fd_b]
                        exc = close_fd_slots(slots, closer=_spy_close)
                        assert isinstance(exc, KeyboardInterrupt)
                        assert slots == [-1, -1]
                        assert len(handlers_seen) == 2
                    elif helper_kind == "tracked_handles":
                        handles = [(101, 1, fd_a), (102, 2, fd_b)]
                        with pytest.raises(KeyboardInterrupt, match="entry interrupt #1"):
                            close_tracked_handles(handles, closer=_spy_close)
                        assert handles == []
                        assert len(handlers_seen) == 2
                    else:
                        handles = [(101, 1, fd_a), (102, 2, fd_b)]
                        with pytest.raises(KeyboardInterrupt, match="entry interrupt #1"):
                            pop_and_close_last_handle(handles, closer=_spy_close)
                        assert handles == [(101, 1, fd_a)]
                        assert len(handlers_seen) == 1
                        assert fd_a in owned
                assert entry_calls[0] == 2
                # Every close inside the fallback ran with the deferring handler installed.
                assert all(h is turbo_freeze._record_deferred_sigint for h in handlers_seen)
            finally:
                for fd in list(owned):
                    owned.discard(fd)
                    with contextlib.suppress(OSError):
                        real_close(fd)

        # --- 1b. If even _defer_sigint_core() cannot enter, untouched fds stay owned and
        # survive unwinding in _RETAINED_FD_OWNERS until protected cleanup can run ---
        fd_s = os.open(os.devnull, os.O_RDONLY)
        fd_h = os.open(os.devnull, os.O_RDONLY)
        fd_p = os.open(os.devnull, os.O_RDONLY)
        owned_keep = {fd_s, fd_h, fd_p}
        closed_keep: list[int] = []

        @contextlib.contextmanager
        def _never_enter() -> Iterator[None]:
            raise KeyboardInterrupt("cannot enter deferral")
            yield  # pragma: no cover

        def _real_track_keep(fd: int) -> None:
            owned_keep.discard(fd)
            closed_keep.append(fd)
            real_close(fd)

        try:
            slots_keep = [fd_s]
            handles_keep = [(201, 1, fd_h)]
            pop_handles_keep = [(202, 2, fd_p)]
            with monkeypatch.context() as mp:
                mp.setattr(turbo_freeze, "_defer_sigint", _never_enter)
                mp.setattr(turbo_freeze, "_defer_sigint_core", _never_enter)
                exc_k = close_fd_slots(slots_keep, closer=_real_track_keep)
                assert isinstance(exc_k, KeyboardInterrupt)
                with pytest.raises(KeyboardInterrupt, match="cannot enter deferral"):
                    close_tracked_handles(handles_keep, closer=_real_track_keep)
                with pytest.raises(KeyboardInterrupt, match="cannot enter deferral"):
                    pop_and_close_last_handle(pop_handles_keep, closer=_real_track_keep)
            assert closed_keep == []
            assert slots_keep == [fd_s]
            assert handles_keep == [(201, 1, fd_h)]
            assert pop_handles_keep == [(202, 2, fd_p)]
            for fd in (fd_s, fd_h, fd_p):
                assert fcntl_mod.fcntl(fd, fcntl_mod.F_GETFD) >= 0
            # Once deferral is restored, protected drain closes all three exactly once.
            assert turbo_freeze.drain_retained_unclosed_fds() == 0
            assert sorted(closed_keep) == sorted([fd_s, fd_h, fd_p])
            assert slots_keep == [-1]
            assert handles_keep == []
            assert pop_handles_keep == []
            # Calling drain again is a no-op (never retries an already-closed fd).
            assert turbo_freeze.drain_retained_unclosed_fds() == 0
            assert len(closed_keep) == 3
            for fd in (fd_s, fd_h, fd_p):
                with pytest.raises(OSError, match=r"\S") as fd_err:
                    fcntl_mod.fcntl(fd, fcntl_mod.F_GETFD)
                assert fd_err.value.errno == errno_mod.EBADF
        finally:
            turbo_freeze.drain_retained_unclosed_fds()
            for fd in list(owned_keep):
                owned_keep.discard(fd)
                with contextlib.suppress(OSError):
                    real_close(fd)

        # --- 2. PRRT_kwDOWLcHvc7EMJzS: Real SIGINT during pidfd acquisition never leaks ---
        monkeypatch.setattr(os, "getpid", lambda: 99991)
        monkeypatch.setattr(os, "getppid", lambda: 99990)

        for site in ("refreeze", "resume", "thaw_best_effort", "freeze_sigstop"):
            site_paths = SimboxPaths(home=tmp_path / f"acq-sigint-{site}")
            site_paths.native_freeze_dir.mkdir(parents=True, exist_ok=True)
            opened_site_fds: list[int] = []
            closed_site_fds: list[int] = []
            live_site_fds: set[int] = set()
            sigs_site: list[tuple[int, int]] = []

            def _open_with_sigint(
                pid: int,
                *_a: Any,
                _opened: list[int] = opened_site_fds,
                _live: set[int] = live_site_fds,
                **_kw: Any,
            ) -> int:
                fd = os.open(os.devnull, os.O_RDONLY)
                _opened.append(fd)
                _live.add(fd)
                # Queue a real SIGINT while inside defer_sigint(): must wait until fd is registered.
                real_kill(real_pid, signal_mod.SIGINT)
                return fd

            def _track_close(
                fd: int,
                *,
                _live: set[int] = live_site_fds,
                _closed: list[int] = closed_site_fds,
            ) -> None:
                if fd in _live:
                    _live.discard(fd)
                    _closed.append(fd)
                real_close(fd)

            site_client = NativeTurboClient(paths=site_paths, list_devices_fn=lambda: [])
            try:
                with monkeypatch.context() as mp:
                    mp.setattr(turbo_pool, "_open_verified_pidfd", _open_with_sigint)
                    mp.setattr(
                        turbo_pool.signal,
                        "pidfd_send_signal",
                        lambda fd, sig, _s=sigs_site: _s.append((fd, int(sig))),
                        raising=False,
                    )
                    mp.setattr(os, "close", _track_close)
                    if site == "refreeze":
                        with pytest.raises(KeyboardInterrupt):
                            turbo_pool._refreeze_resumed_pids_best_effort(
                                [(80001, 801)],
                                clean_dev="phone",
                                my_uid=my_uid,
                                proc_root=tmp_path,
                                freeze_dir=site_paths.native_freeze_dir,
                            )
                    elif site == "resume":
                        maybe_res: list[tuple[int, int]] = []
                        with pytest.raises(KeyboardInterrupt):
                            turbo_pool._resume_verified_pid(
                                80001,
                                801,
                                clean_dev="phone",
                                my_uid=my_uid,
                                proc_root=tmp_path,
                                maybe_resumed_pids=maybe_res,
                                on_before_signal=lambda: None,
                                on_not_resumed=lambda: None,
                            )
                        assert maybe_res == []
                    elif site == "thaw_best_effort":
                        rec_t = FrozenDeviceRecord(
                            device="phone",
                            method="sigstop",
                            frozen_at="2026-12-15T00:00:00+00:00",
                            cgroup_freeze_file=None,
                            pids=((80001, 801),),
                        )
                        with pytest.raises(KeyboardInterrupt):
                            site_client._thaw_record_best_effort(rec_t, proc_root=tmp_path)
                    else:
                        mp.setattr(
                            turbo_pool,
                            "_discover_device_pids",
                            lambda *_a, **_kw: [(80001, 801)],
                        )
                        mp.setattr(site_client, "ps", lambda *_a, **_kw: {})
                        with pytest.raises(KeyboardInterrupt):
                            site_client.freeze_device("phone", exclusive_cgroup=False)
                        assert not (site_paths.native_freeze_dir / "phone.json").exists()
                assert len(opened_site_fds) == 1
                assert closed_site_fds == opened_site_fds
                assert live_site_fds == set()
                assert sigs_site == []
                with pytest.raises(OSError, match=r"\S") as fd_err:
                    fcntl_mod.fcntl(opened_site_fds[0], fcntl_mod.F_GETFD)
                assert fd_err.value.errno == errno_mod.EBADF
            finally:
                for fd in list(live_site_fds):
                    live_site_fds.discard(fd)
                    with contextlib.suppress(OSError):
                        real_close(fd)
    finally:
        signal_mod.signal(signal_mod.SIGINT, orig_sigint)

    # --- 3. PRRT_kwDOWLcHvc7EMJzX: Cancellation in _thaw_record_best_effort cleanup propagates ---
    for pid_count in (1, 2):
        rb_dir = tmp_path / f"rb-cancel-{pid_count}"
        rb_paths = SimboxPaths(home=rb_dir / "home")
        rb_proc = rb_dir / "proc"
        rb_pids = [(81001, 811)] if pid_count == 1 else [(81001, 811), (81002, 812)]
        for rpid, rst in rb_pids:
            pdir = rb_proc / str(rpid)
            pdir.mkdir(parents=True, exist_ok=True)
            (pdir / "status").write_text(
                f"Name:\tx86sim\nUid:\t{my_uid}\t{my_uid}\t{my_uid}\t{my_uid}\n"
            )
            (pdir / "stat").write_text(
                f"{rpid} (x86sim) S " + " ".join(["0"] * 18) + f" {rst} 0 0\n"
            )
            (pdir / "cmdline").write_bytes(b"/usr/bin/x86sim\x00--device\x00device-a64-phone\x00")
            (pdir / "environ").write_bytes(f"SIMULATOR_UDID={udid_a}\x00".encode())
        rb_fds: dict[int, int] = {}
        rb_cont_fds: set[int] = set()
        rb_sigs: list[tuple[int, int]] = []
        rb_ki_fired = [False]
        rb_live_fds: set[int] = set()

        def _rb_open(
            pid: int,
            *_a: Any,
            _m: dict[int, int] = rb_fds,
            _live: set[int] = rb_live_fds,
            **_kw: Any,
        ) -> int:
            fd = os.open(os.devnull, os.O_RDONLY)
            _m[fd] = pid
            _live.add(fd)
            return fd

        def _rb_send(
            fd: int,
            sig: int,
            *_a: Any,
            _m: dict[int, int] = rb_fds,
            _sigs: list[tuple[int, int]] = rb_sigs,
            _cf: set[int] = rb_cont_fds,
        ) -> None:
            _sigs.append((_m[fd], int(sig)))
            if sig == signal_mod.SIGCONT:
                _cf.add(fd)

        def _rb_close(
            fd: int,
            *,
            _cf: set[int] = rb_cont_fds,
            _fired: list[bool] = rb_ki_fired,
            _live: set[int] = rb_live_fds,
        ) -> None:
            _live.discard(fd)
            real_close(fd)
            if fd in _cf and not _fired[0]:
                _fired[0] = True
                raise KeyboardInterrupt("cancelled closing rollback pidfd")

        rb_client = NativeTurboClient(paths=rb_paths, list_devices_fn=lambda: [])
        probe_calls = [0]

        def _rb_probe(
            _dev: str,
            *,
            timeout: float = 10.0,
            _pc: list[int] = probe_calls,
        ) -> str:
            _pc[0] += 1
            # Match expected UUID pre-freeze, mismatch post-freeze to trigger rollback.
            return udid_a if _pc[0] <= 2 else "44444444-aaaa-4bbb-8ccc-444444444444"

        try:
            with monkeypatch.context() as mp:
                mp.setattr(os, "kill", lambda pid, sig: None)
                mp.setattr(
                    turbo_pool,
                    "_discover_device_pids",
                    lambda *_a, _p=rb_pids, **_kw: list(_p),
                )
                mp.setattr(turbo_pool, "_open_verified_pidfd", _rb_open)
                mp.setattr(turbo_pool.signal, "pidfd_send_signal", _rb_send, raising=False)
                mp.setattr(rb_client, "ps", lambda *_a, **_kw: {})
                mp.setattr(rb_client, "_probe_device_uuid", _rb_probe)
                mp.setattr(os, "close", _rb_close)
                with pytest.raises(KeyboardInterrupt, match="rollback pidfd") as ki_rb:
                    rb_client.freeze_device(
                        "phone",
                        proc_root=rb_proc,
                        expected_uuid=udid_a,
                        exclusive_cgroup=False,
                    )
            assert rb_ki_fired[0] is True
            assert isinstance(ki_rb.value.__context__, FreezeIdentityMismatchError)
            assert rb_live_fds == set()
            state_f = rb_paths.native_freeze_dir / "phone.json"
            intents_rb = [
                p for p in thaw_intent_paths(rb_paths.native_freeze_dir, "phone") if p.exists()
            ]
            if pid_count == 1:
                # Single PID was already resumed before close cancellation: bookkeeping cleaned up
                # phone.json and thaw intent, then propagated KeyboardInterrupt.
                assert (81001, int(signal_mod.SIGCONT)) in rb_sigs
                assert not state_f.exists()
                assert not intents_rb
            else:
                # Cancellation after PID 1 stopped rollback before PID 2: recovery state and
                # thaw intent remain on disk so PID 2 stays recoverable, then KI propagated.
                assert (81001, int(signal_mod.SIGCONT)) in rb_sigs
                assert (81002, int(signal_mod.SIGCONT)) not in rb_sigs
                assert state_f.exists()
                assert intents_rb
        finally:
            for fd in list(rb_live_fds):
                rb_live_fds.discard(fd)
                with contextlib.suppress(OSError):
                    real_close(fd)


def test_round81_retained_owner_unwind_sigstop_boundary_and_partial_rollback_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R81 PRRT_kwDOWLcHvc7EMbH7, PRRT_kwDOWLcHvc7EMbH_, and Additional #1 (pool.py:1995-1998):
    1. When all protected cleanup entry attempts fail and a caller (_resume_verified_pid)
       unwinds, its untouched local pidfd remains owned in _RETAINED_FD_OWNERS and is closed
       once by protected cleanup without retrying already-closed descriptors.
    2. In freeze_device's initial SIGSTOP loop, an interrupt after opening/tracking PID 2's
       pidfd and before SIGSTOP closes PID 2's pidfd without sending SIGCONT to PID 2 (while
       still rolling back PID 1), whereas SIGINT during PID 2's SIGSTOP sends SIGCONT to both.
    3. When provisional save fails (saved=False) and rollback releases part of a SIGSTOP device
       or captures cancellation during cgroup rollback, the recovery record is guarded with a
       durable thaw intent before publication so both listing modes report thaw_recovery_needed."""
    import errno as errno_mod
    import fcntl as fcntl_mod
    import signal as signal_mod

    import simbox.turbo.freeze as turbo_freeze
    import simbox.turbo.pool as turbo_pool
    from simbox.turbo.freeze import drain_retained_unclosed_fds, thaw_intent_paths

    real_close = os.close
    real_kill = os.kill
    real_pid = os.getpid()
    my_uid = os.geteuid()
    udid_a = "55555555-aaaa-4bbb-8ccc-555555555555"

    # Isolate synthetic PIDs from runner PID/PPID (real_pid captured above for real SIGINT).
    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)

    # --- 1. PRRT_kwDOWLcHvc7EMbH7: Local pidfd survives caller unwinding and drains once ---
    unwound_fds: list[int] = []
    unwound_owned: set[int] = set()
    real_defer_core = turbo_freeze._defer_sigint_core

    @contextlib.contextmanager
    def _fail_all_defer() -> Iterator[None]:
        raise KeyboardInterrupt("all entry attempts interrupted")
        yield  # pragma: no cover

    def _open_unwound(*_a: Any, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        unwound_fds.append(fd)
        unwound_owned.add(fd)
        return fd

    try:
        with monkeypatch.context() as mp:
            mp.setattr(turbo_pool, "_open_verified_pidfd", _open_unwound)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", lambda *_a: None, raising=False)
            # Only block freeze's cleanup deferral so _resume_verified_pid acquires the pidfd,
            # completes SIGCONT, and then fails all 10 protected close entry attempts and unwinds.
            mp.setattr(turbo_pool, "defer_sigint", real_defer_core)
            mp.setattr(turbo_freeze, "_defer_sigint", _fail_all_defer)
            mp.setattr(turbo_freeze, "_defer_sigint_core", _fail_all_defer)
            maybe_u: list[tuple[int, int]] = []
            with pytest.raises(KeyboardInterrupt, match="all entry attempts"):
                turbo_pool._resume_verified_pid(
                    82001,
                    821,
                    clean_dev="phone",
                    my_uid=my_uid,
                    proc_root=tmp_path,
                    maybe_resumed_pids=maybe_u,
                    on_before_signal=lambda: None,
                    on_not_resumed=lambda: None,
                )
        assert len(unwound_fds) == 1
        leaked_candidate = unwound_fds[0]
        # Still open immediately after unwind because protected drain could not start.
        assert fcntl_mod.fcntl(leaked_candidate, fcntl_mod.F_GETFD) >= 0
        # Next protected cleanup drains the surviving owner automatically without leaking.
        next_fd = os.open(os.devnull, os.O_RDONLY)
        unwound_owned.add(next_fd)
        next_slots = [next_fd]
        assert turbo_freeze.close_fd_slots(next_slots) is None
        unwound_owned.discard(next_fd)
        unwound_owned.discard(leaked_candidate)
        assert next_slots == [-1]
        # Verify automatic drain closed leaked_candidate BEFORE calling explicit drain.
        for fd in (leaked_candidate, next_fd):
            with pytest.raises(OSError, match=r"\S") as fd_err:
                fcntl_mod.fcntl(fd, fcntl_mod.F_GETFD)
            assert fd_err.value.errno == errno_mod.EBADF
        # Explicit drain is now a no-op with zero remaining owners.
        assert drain_retained_unclosed_fds() == 0
    finally:
        drain_retained_unclosed_fds()
        for fd in list(unwound_owned):
            unwound_owned.discard(fd)
            with contextlib.suppress(OSError):
                real_close(fd)

    # --- 2. PRRT_kwDOWLcHvc7EMbH_: Interrupt after PID 2 pidfd open & before SIGSTOP ---
    orig_sigint = signal_mod.getsignal(signal_mod.SIGINT)
    signal_mod.signal(signal_mod.SIGINT, signal_mod.default_int_handler)
    try:
        for interrupt_stage in ("before_sigstop", "during_sigstop"):
            st_paths = SimboxPaths(home=tmp_path / f"sigstop-boundary-{interrupt_stage}")
            st_fd_to_pid: dict[int, int] = {}
            st_live_fds: set[int] = set()
            st_sigs: list[tuple[int, int]] = []
            defer_calls = [0]
            real_pool_defer = turbo_pool.defer_sigint

            def _st_open(
                pid: int,
                *_a: Any,
                _m: dict[int, int] = st_fd_to_pid,
                _live: set[int] = st_live_fds,
                **_kw: Any,
            ) -> int:
                fd = os.open(os.devnull, os.O_RDONLY)
                _m[fd] = pid
                _live.add(fd)
                return fd

            def _st_send(
                fd: int,
                sig: int,
                *_a: Any,
                _stage: str = interrupt_stage,
                _m: dict[int, int] = st_fd_to_pid,
                _sigs: list[tuple[int, int]] = st_sigs,
            ) -> None:
                pid = _m[fd]
                _sigs.append((pid, int(sig)))
                if _stage == "during_sigstop" and pid == 83002 and sig == signal_mod.SIGSTOP:
                    real_kill(real_pid, signal_mod.SIGINT)

            @contextlib.contextmanager
            def _st_defer(
                _orig: Any = real_pool_defer,
                _calls: list[int] = defer_calls,
                _stage: str = interrupt_stage,
            ) -> Iterator[None]:
                _calls[0] += 1
                # Calls 1-2: PID 1 open & SIGSTOP; Call 3: PID 2 open; Call 4: PID 2 SIGSTOP entry.
                if _stage == "before_sigstop" and _calls[0] == 4:
                    raise KeyboardInterrupt("interrupted right before PID 2 SIGSTOP")
                with _orig():
                    yield

            def _st_close(fd: int, *, _live: set[int] = st_live_fds) -> None:
                _live.discard(fd)
                real_close(fd)

            st_client = NativeTurboClient(paths=st_paths, list_devices_fn=lambda: [])
            try:
                with monkeypatch.context() as mp:
                    mp.setattr(
                        turbo_pool,
                        "_discover_device_pids",
                        lambda *_a, **_kw: [(83001, 831), (83002, 832)],
                    )
                    mp.setattr(turbo_pool, "_open_verified_pidfd", _st_open)
                    mp.setattr(turbo_pool.signal, "pidfd_send_signal", _st_send, raising=False)
                    mp.setattr(turbo_pool, "defer_sigint", _st_defer)
                    mp.setattr(st_client, "ps", lambda *_a, **_kw: {})
                    mp.setattr(os, "close", _st_close)
                    with pytest.raises(KeyboardInterrupt):
                        st_client.freeze_device("phone", exclusive_cgroup=False)
                assert st_live_fds == set()
                assert (83001, int(signal_mod.SIGSTOP)) in st_sigs
                assert (83001, int(signal_mod.SIGCONT)) in st_sigs
                if interrupt_stage == "before_sigstop":
                    # PID 2 was tracked in pending_slot but SIGSTOP never ran -> NO SIGCONT!
                    assert (83002, int(signal_mod.SIGSTOP)) not in st_sigs
                    assert (83002, int(signal_mod.SIGCONT)) not in st_sigs
                else:
                    # SIGINT arrived during PID 2 SIGSTOP -> rollback SIGCONTs both PIDs!
                    assert (83002, int(signal_mod.SIGSTOP)) in st_sigs
                    assert (83002, int(signal_mod.SIGCONT)) in st_sigs
                for fd in st_fd_to_pid:
                    with pytest.raises(OSError, match=r"\S") as fd_err:
                        fcntl_mod.fcntl(fd, fcntl_mod.F_GETFD)
                    assert fd_err.value.errno == errno_mod.EBADF
            finally:
                for fd in list(st_live_fds):
                    st_live_fds.discard(fd)
                    with contextlib.suppress(OSError):
                        real_close(fd)
    finally:
        signal_mod.signal(signal_mod.SIGINT, orig_sigint)

    # --- 3a. Additional #1 (pool.py:1995-1998): saved=False partial SIGSTOP rollback guards
    # recovery record with durable thaw intent so both listing modes set thaw_recovery_needed ---
    pr_paths = SimboxPaths(home=tmp_path / "partial-rb-guard-sigstop")
    pr_fds: dict[int, int] = {}
    pr_live: set[int] = set()
    pr_cont_fds: set[int] = set()
    pr_ki_done = [False]
    pr_write_calls = [0]
    real_atomic_pr = turbo_pool.atomic_write_json

    def _pr_open(pid: int, *_a: Any, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        pr_fds[fd] = pid
        pr_live.add(fd)
        return fd

    def _pr_send(fd: int, sig: int, *_a: Any) -> None:
        if sig == signal_mod.SIGCONT:
            pr_cont_fds.add(fd)

    def _pr_close(fd: int) -> None:
        pr_live.discard(fd)
        real_close(fd)
        if fd in pr_cont_fds and not pr_ki_done[0]:
            pr_ki_done[0] = True
            raise KeyboardInterrupt("cancelled closing PID 1 rollback pidfd")

    guard_seen_before_pr_write = [False]

    def _pr_write(path: Path, payload: Any) -> None:
        pr_write_calls[0] += 1
        if pr_write_calls[0] == 1:
            raise OSError(errno_mod.EIO, "initial provisional save failed before rename")
        # Matching thaw-intent guard MUST already exist on disk BEFORE recovery publication.
        intents_now = [p for p in thaw_intent_paths(path.parent, "phone") if p.exists()]
        assert intents_now
        intent_doc = json.loads(intents_now[0].read_text(encoding="utf-8"))
        expected_bytes = (
            json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n"
        ).encode("utf-8")
        assert intent_doc["state_filename"] == "phone.json"
        assert intent_doc["record_sha256"] == turbo_freeze.hash_freeze_record_bytes(expected_bytes)
        guard_seen_before_pr_write[0] = True
        real_atomic_pr(path, payload)

    pr_client = NativeTurboClient(paths=pr_paths, list_devices_fn=lambda: [])
    try:
        with monkeypatch.context() as mp:
            mp.setattr(
                turbo_pool,
                "_discover_device_pids",
                lambda *_a, **_kw: [(84001, 841), (84002, 842)],
            )
            mp.setattr(turbo_pool, "_open_verified_pidfd", _pr_open)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _pr_send, raising=False)
            mp.setattr(turbo_pool, "atomic_write_json", _pr_write)
            mp.setattr(pr_client, "ps", lambda *_a, **_kw: {})
            mp.setattr(os, "close", _pr_close)
            with pytest.raises(KeyboardInterrupt, match="PID 1 rollback pidfd"):
                pr_client.freeze_device("phone", exclusive_cgroup=False)
        assert pr_ki_done[0] is True
        assert guard_seen_before_pr_write[0] is True
        assert pr_live == set()
        assert (pr_paths.native_freeze_dir / "phone.json").exists()
        assert [p for p in thaw_intent_paths(pr_paths.native_freeze_dir, "phone") if p.exists()]
        (rec_non_strict,) = pr_client.list_frozen_devices(strict=False)
        (rec_strict,) = pr_client.list_frozen_devices(strict=True)
        assert rec_non_strict.thaw_recovery_needed is True
        assert rec_strict.thaw_recovery_needed is True
    finally:
        for fd in list(pr_live):
            pr_live.discard(fd)
            with contextlib.suppress(OSError):
                real_close(fd)

    # --- 3b. Additional #1 (pool.py:1995-1998): saved=False cancelled cgroup rollback guards
    # recovery record with durable thaw intent so both listing modes set thaw_recovery_needed ---
    cg_dir = tmp_path / "partial-rb-guard-cgroup"
    cg_paths = SimboxPaths(home=cg_dir / "home")
    cg_proc = cg_dir / "proc"
    cg_root = cg_dir / "cgroup"
    cg_leaf = cg_root / "simbox" / "x86sim-phone"
    cg_leaf.mkdir(parents=True)
    (cg_leaf / "cgroup.procs").write_text("85001\n", encoding="utf-8")
    (cg_leaf / "cgroup.freeze").write_text("0\n", encoding="utf-8")
    (cg_leaf / "cgroup.events").write_text("populated 1\nfrozen 1\n", encoding="utf-8")
    p85 = cg_proc / "85001"
    p85.mkdir(parents=True)
    (p85 / "status").write_text(f"Name:\tx86sim\nUid:\t{my_uid}\t{my_uid}\t{my_uid}\t{my_uid}\n")
    (p85 / "stat").write_text("85001 (x86sim) S " + " ".join(["0"] * 18) + " 851 0 0\n")
    (p85 / "cmdline").write_bytes(b"/usr/bin/x86sim\x00--device\x00device-a64-phone\x00")
    (p85 / "environ").write_bytes(f"SIMULATOR_UDID={udid_a}\x00".encode())
    (p85 / "cgroup").write_text("0::/simbox/x86sim-phone\n", encoding="utf-8")

    cg_writes = [0]
    guard_seen_before_cg_write = [False]
    real_write_cg_r81 = turbo_pool._write_cgroup_freeze_value

    def _cg_write_fail_first(path: Path, payload: Any) -> None:
        cg_writes[0] += 1
        if cg_writes[0] == 1:
            raise OSError(errno_mod.EIO, "provisional cgroup save failed before rename")
        intents_now = [p for p in thaw_intent_paths(path.parent, "phone") if p.exists()]
        assert intents_now
        intent_doc = json.loads(intents_now[0].read_text(encoding="utf-8"))
        expected_bytes = (
            json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n"
        ).encode("utf-8")
        assert intent_doc["state_filename"] == "phone.json"
        assert intent_doc["record_sha256"] == turbo_freeze.hash_freeze_record_bytes(expected_bytes)
        guard_seen_before_cg_write[0] = True
        real_atomic_pr(path, payload)

    def _cg_cancel_on_unfreeze(freeze_file: Path, value: str, **kw: Any) -> tuple[int, int]:
        if value == "0":
            freeze_file.write_text("0\n", encoding="utf-8")
            raise KeyboardInterrupt("cancelled during cgroup rollback unfreeze")
        return real_write_cg_r81(freeze_file, value, **kw)

    cg_client = NativeTurboClient(paths=cg_paths, list_devices_fn=lambda: [])
    with monkeypatch.context() as mp:
        mp.setattr(turbo_pool, "atomic_write_json", _cg_write_fail_first)
        mp.setattr(turbo_pool, "_write_cgroup_freeze_value", _cg_cancel_on_unfreeze)
        mp.setattr(cg_client, "ps", lambda *_a, **_kw: {})
        with pytest.raises(KeyboardInterrupt, match="cgroup rollback unfreeze"):
            cg_client.freeze_device(
                "phone",
                proc_root=cg_proc,
                cgroup_root=cg_root,
                exclusive_cgroup=True,
            )
    assert guard_seen_before_cg_write[0] is True
    assert (cg_paths.native_freeze_dir / "phone.json").exists()
    assert [p for p in thaw_intent_paths(cg_paths.native_freeze_dir, "phone") if p.exists()]
    (cg_non_strict,) = cg_client.list_frozen_devices(strict=False)
    (cg_strict,) = cg_client.list_frozen_devices(strict=True)
    assert cg_non_strict.thaw_recovery_needed is True
    assert cg_strict.thaw_recovery_needed is True


def test_round82_exclusive_retained_fd_claim_and_unwritable_guard_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R82 PRRT_kwDOWLcHvc7EMumG and PRRT_kwDOWLcHvc7EMumI:
    1. Concurrent caller drain and retained-owner drain across close_fd_slots,
       close_tracked_handles, and pop_and_close_last_handle claim each descriptor exclusively
       under lock before closing, so every descriptor closes exactly once and a reused fd
       opened right after close is never closed by the racing thread.
    2. When saved=False rollback cannot write a thaw-intent guard (e.g., unreadable older
       intent blocks publication), rollback persists the recovery record before starting any
       partial release so no PID is stranded.
    3. When neither the guard nor pre-release save succeeds and a partial cancelled rollback
       later retries recovery save, the saved record embeds thaw_recovery_needed=True so both
       listing modes and warm_pool treat it as needing recovery while thaw_device recovers it."""
    import errno as errno_mod
    import fcntl as fcntl_mod
    import signal as signal_mod
    import threading as threading_mod

    import simbox.turbo.freeze as turbo_freeze
    import simbox.turbo.pool as turbo_pool
    from simbox.turbo.freeze import (
        close_fd_slots,
        close_tracked_handles,
        drain_retained_unclosed_fds,
        pop_and_close_last_handle,
        thaw_intent_paths,
    )

    real_close = os.close

    # --- 1. PRRT_kwDOWLcHvc7EMumG: Exclusive descriptor claim across concurrent drains ---
    for helper_kind in ("fd_slots", "tracked_handles", "pop_last"):
        fd0 = os.open(os.devnull, os.O_RDONLY)
        owned = {fd0}
        close_counts: dict[int, int] = {fd0: 0}
        count_lock = threading_mod.Lock()
        reused_owned: set[int] = set()
        barrier = threading_mod.Barrier(2, timeout=5.0)
        close_entered = threading_mod.Event()
        release_close = threading_mod.Event()

        @contextlib.contextmanager
        def _fail_entry() -> Iterator[None]:
            raise KeyboardInterrupt("entry blocked")
            yield  # pragma: no cover

        def _racing_close(
            fd: int,
            *,
            _owned: set[int] = owned,
            _counts: dict[int, int] = close_counts,
            _lock: threading_mod.Lock = count_lock,
            _reused: set[int] = reused_owned,
            _entered: threading_mod.Event = close_entered,
            _rel: threading_mod.Event = release_close,
        ) -> None:
            with _lock:
                _counts[fd] = _counts.get(fd, 0) + 1
                first = _counts[fd] == 1
                _owned.discard(fd)
            real_close(fd)
            if first:
                # Immediately open a replacement fd and pause so any unguarded racing drain
                # would observe and close the replacement if claiming were not exclusive.
                new_fd = os.open(os.devnull, os.O_RDONLY)
                with _lock:
                    _reused.add(new_fd)
                _entered.set()
                _rel.wait(timeout=2.0)

        slots_r: list[int] = [fd0]
        handles_r: list[tuple[int, int, int]] = [(901, 11, fd0)]
        try:
            # Retain the owner in _RETAINED_FD_OWNERS by blocking deferral entry.
            with monkeypatch.context() as mp:
                mp.setattr(turbo_freeze, "_defer_sigint", _fail_entry)
                mp.setattr(turbo_freeze, "_defer_sigint_core", _fail_entry)
                if helper_kind == "fd_slots":
                    assert isinstance(
                        close_fd_slots(slots_r, closer=_racing_close), KeyboardInterrupt
                    )
                elif helper_kind == "tracked_handles":
                    with pytest.raises(KeyboardInterrupt):
                        close_tracked_handles(handles_r, closer=_racing_close)
                else:
                    with pytest.raises(KeyboardInterrupt):
                        pop_and_close_last_handle(handles_r, closer=_racing_close)
            assert close_counts[fd0] == 0

            thread_errs: list[BaseException] = []

            def _caller_retry(
                _kind: str = helper_kind,
                _bar: threading_mod.Barrier = barrier,
                _slots: list[int] = slots_r,
                _handles: list[tuple[int, int, int]] = handles_r,
                _closer: Any = _racing_close,
                _errs: list[BaseException] = thread_errs,
                _rel: threading_mod.Event = release_close,
            ) -> None:
                try:
                    _bar.wait()
                    if _kind == "fd_slots":
                        close_fd_slots(_slots, closer=_closer)
                    elif _kind == "tracked_handles":
                        close_tracked_handles(_handles, closer=_closer)
                    else:
                        pop_and_close_last_handle(_handles, closer=_closer)
                except BaseException as exc:
                    _errs.append(exc)
                finally:
                    _rel.set()

            def _registry_drain(
                _bar: threading_mod.Barrier = barrier,
                _errs: list[BaseException] = thread_errs,
                _rel: threading_mod.Event = release_close,
            ) -> None:
                try:
                    _bar.wait()
                    drain_retained_unclosed_fds()
                except BaseException as exc:
                    _errs.append(exc)
                finally:
                    _rel.set()

            t_caller = threading_mod.Thread(target=_caller_retry)
            t_reg = threading_mod.Thread(target=_registry_drain)
            t_caller.start()
            t_reg.start()
            t_caller.join(timeout=10.0)
            t_reg.join(timeout=10.0)
            assert not t_caller.is_alive()
            assert not t_reg.is_alive()
            assert thread_errs == []
            assert close_counts[fd0] == 1
            assert drain_retained_unclosed_fds() == 0
            assert len(reused_owned) == 1
            rep_fd = next(iter(reused_owned))
            # Replacement fd opened immediately after close must still be OPEN!
            assert fcntl_mod.fcntl(rep_fd, fcntl_mod.F_GETFD) >= 0
        finally:
            release_close.set()
            drain_retained_unclosed_fds()
            for rfd in list(reused_owned):
                reused_owned.discard(rfd)
                with contextlib.suppress(OSError):
                    real_close(rfd)
            for fd in list(owned):
                owned.discard(fd)
                with contextlib.suppress(OSError):
                    real_close(fd)

    # Isolate synthetic PIDs from runner PID/PPID for pool & warm_pool cases below.
    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)

    # --- 2a. PRRT_kwDOWLcHvc7EMumI: Unreadable older intent blocks guard write -> rollback
    # saves phone.json WITHOUT beginning a partial release ---
    u_paths = SimboxPaths(home=tmp_path / "unwritable-guard-no-partial")
    u_paths.native_freeze_dir.mkdir(parents=True, exist_ok=True)
    primary_intent, _ = thaw_intent_paths(u_paths.native_freeze_dir, "phone")
    # Corrupt/unreadable older intent prevents _write_thaw_intent from overwriting it.
    primary_intent.write_text("{corrupt-intent", encoding="utf-8")

    u_sigs: list[tuple[int, int]] = []
    u_fds: dict[int, int] = {}
    u_live: set[int] = set()
    u_writes = [0]
    real_atomic_u = turbo_pool.atomic_write_json

    def _u_open(pid: int, *_a: Any, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        u_fds[fd] = pid
        u_live.add(fd)
        return fd

    def _u_send(fd: int, sig: int, *_a: Any) -> None:
        u_sigs.append((u_fds[fd], int(sig)))

    def _u_close(fd: int) -> None:
        u_live.discard(fd)
        real_close(fd)

    def _u_write(path: Path, payload: Any) -> None:
        u_writes[0] += 1
        if u_writes[0] == 1:
            raise OSError(errno_mod.EIO, "initial provisional save failed")
        real_atomic_u(path, payload)

    u_client = NativeTurboClient(paths=u_paths, list_devices_fn=lambda: [])
    try:
        with monkeypatch.context() as mp:
            mp.setattr(
                turbo_pool,
                "_discover_device_pids",
                lambda *_a, **_kw: [(86001, 861), (86002, 862)],
            )
            mp.setattr(turbo_pool, "_open_verified_pidfd", _u_open)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _u_send, raising=False)
            mp.setattr(turbo_pool, "atomic_write_json", _u_write)
            mp.setattr(u_client, "ps", lambda *_a, **_kw: {})
            mp.setattr(os, "close", _u_close)
            with pytest.raises(IphoneBridgeError, match="Failed to save freeze metadata"):
                u_client.freeze_device("phone", exclusive_cgroup=False)
        assert u_live == set()
        # No partial release was started: zero SIGCONTs sent, both PIDs stay recoverable on disk.
        assert (86001, int(signal_mod.SIGCONT)) not in u_sigs
        assert (86002, int(signal_mod.SIGCONT)) not in u_sigs
        assert (u_paths.native_freeze_dir / "phone.json").exists()
        (u_non_strict,) = u_client.list_frozen_devices(strict=False)
        (u_strict,) = u_client.list_frozen_devices(strict=True)
        assert u_non_strict.pids == ((86001, 861), (86002, 862))
        assert u_non_strict.thaw_recovery_needed is True
        assert u_strict.thaw_recovery_needed is True
        u_idx = warm_pool_index.build_x86sim_freeze_index(u_paths)
        assert u_idx.by_name["phone"][0] is True and u_idx.by_name["phone"][1] is False
    finally:
        for fd in list(u_live):
            u_live.discard(fd)
            with contextlib.suppress(OSError):
                real_close(fd)

    # --- 2b. PRRT_kwDOWLcHvc7EMumI: Both guard write and pre-release save fail -> best-effort
    # partial cancelled rollback embeds thaw_recovery_needed=True in recovery phone.json ---
    e_paths = SimboxPaths(home=tmp_path / "embedded-recovery-flag")
    e_fds: dict[int, int] = {}
    e_live: set[int] = set()
    e_cont_fds: set[int] = set()
    e_ki_done = [False]
    e_writes = [0]
    e_sigs: list[tuple[int, int]] = []
    e_block_b = [True]

    def _e_open(pid: int, *_a: Any, **_kw: Any) -> int:
        if pid == 87002 and e_block_b[0] and e_ki_done[0]:
            raise OSError(errno_mod.EPERM, "transient EPERM reopening PID B")
        fd = os.open(os.devnull, os.O_RDONLY)
        e_fds[fd] = pid
        e_live.add(fd)
        return fd

    def _e_send(fd: int, sig: int, *_a: Any) -> None:
        e_sigs.append((e_fds[fd], int(sig)))
        if sig == signal_mod.SIGCONT:
            e_cont_fds.add(fd)

    def _e_close(fd: int) -> None:
        e_live.discard(fd)
        real_close(fd)
        if fd in e_cont_fds and not e_ki_done[0]:
            e_ki_done[0] = True
            raise KeyboardInterrupt("cancelled closing PID A rollback pidfd")

    def _e_write(path: Path, payload: Any) -> None:
        e_writes[0] += 1
        # Fail provisional save (#1) and pre-release fallback save (#2);
        # succeed on final retry (#3).
        if e_writes[0] <= 2:
            raise OSError(errno_mod.EIO, f"transient write failure #{e_writes[0]}")
        real_atomic_u(path, payload)

    e_client = NativeTurboClient(paths=e_paths, list_devices_fn=lambda: [])
    try:
        with monkeypatch.context() as mp:
            mp.setattr(
                turbo_pool,
                "_discover_device_pids",
                lambda *_a, **_kw: [(87001, 871), (87002, 872)],
            )
            mp.setattr(turbo_pool, "_open_verified_pidfd", _e_open)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _e_send, raising=False)
            mp.setattr(turbo_pool, "atomic_write_json", _e_write)
            mp.setattr(
                turbo_pool,
                "_write_thaw_intent",
                lambda *_a, **_kw: (_ for _ in ()).throw(
                    IphoneBridgeError("guard directory temporarily unwritable")
                ),
            )
            mp.setattr(e_client, "ps", lambda *_a, **_kw: {})
            mp.setattr(os, "close", _e_close)
            with pytest.raises(KeyboardInterrupt, match="PID A rollback pidfd"):
                e_client.freeze_device("phone", exclusive_cgroup=False)
        assert e_ki_done[0] is True
        assert e_live == set()
        assert (87001, int(signal_mod.SIGCONT)) in e_sigs
        assert (87002, int(signal_mod.SIGCONT)) not in e_sigs
        e_state = e_paths.native_freeze_dir / "phone.json"
        assert e_state.exists()
        # No separate thaw-intent file exists, yet embedded thaw_recovery_needed=True guards it!
        assert not [p for p in thaw_intent_paths(e_paths.native_freeze_dir, "phone") if p.exists()]
        raw_doc = json.loads(e_state.read_text(encoding="utf-8"))
        assert raw_doc.get("thaw_recovery_needed") is True
        (e_non_strict,) = e_client.list_frozen_devices(strict=False)
        (e_strict,) = e_client.list_frozen_devices(strict=True)
        assert e_non_strict.thaw_recovery_needed is True
        assert e_strict.thaw_recovery_needed is True
        # Warm pool index and direct lookup treat embedded
        # thaw_recovery_needed=True as tainted.
        e_idx = warm_pool_index.build_x86sim_freeze_index(e_paths)
        assert e_idx.by_name["phone"] == (True, False, None, False)
        assert warm_pool_index.lookup_x86sim_freeze_record_status(e_paths, "phone") == (
            True,
            False,
            None,
            False,
        )
        # UUID-bound embedded thaw_recovery_needed=True also taints its UUID in warm_pool.
        udid_e = "eeeeeeee-1111-4222-8333-eeeeeeeeeeee"
        e_uid_paths = SimboxPaths(home=tmp_path / "embedded-recovery-uuid")
        e_uid_paths.native_freeze_dir.mkdir(parents=True, exist_ok=True)
        (e_uid_paths.native_freeze_dir / "phone.json").write_text(
            json.dumps(
                {
                    **raw_doc,
                    "device_uuid": udid_e,
                    "thaw_recovery_needed": True,
                }
            ),
            encoding="utf-8",
        )
        e_uid_idx = warm_pool_index.build_x86sim_freeze_index(e_uid_paths)
        assert e_uid_idx.by_name["phone"] == (True, False, None, False)
        assert e_uid_idx.tainted_uuid_basenames == {udid_e: ("phone.json",)}
        assert warm_pool_index.lookup_x86sim_freeze_record_status(e_uid_paths, "phone") == (
            True,
            False,
            udid_e,
            False,
        )
        # Operator/thaw_device can still recover PID B and clean up phone.json.
        e_block_b[0] = False
        with monkeypatch.context() as mp:
            mp.setattr(turbo_pool, "_open_verified_pidfd", _e_open)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _e_send, raising=False)
            mp.setattr(os, "close", _e_close)
            thaw_res = e_client.thaw_device("phone")
        assert thaw_res["resumed_processes"] == 2
        assert not e_state.exists()
    finally:
        for fd in list(e_live):
            e_live.discard(fd)
            with contextlib.suppress(OSError):
                real_close(fd)


def test_round83_cgroup_handoff_revert_unusable_record_guard_ki_and_owner_uuid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R83 PRRT_kwDOWLcHvc7ENFT3 and Outside #1-#3:
    1. After write_cgroup_freeze_value hands fd_slots to _close_fd_slots, _try_revert_freeze
       never writes through fd_slots[1] (which a concurrent retained-owner drain can close
       and reuse), using the identity-checked reopen path for both intact and replaced cgroups.
    2. freeze_device refuses to overwrite an existing unusable phone.json (e.g. partial PID
       with string starttime, corrupt JSON, or unverified empty file) and names phone.json,
       while still allowing missing files and recognized completion artifacts.
    3. KeyboardInterrupt during saved=False rollback guard publication or pre-release record
       save routes through recovery bookkeeping so the full stopped PID set and any published
       guard are preserved (or full release is confirmed before retiring) before re-raising.
    4. warm_pool separates parsed owner UUID from verified-frozen status so a recovery-needed
       or intent-tainted record for UUID B is flagged as an unrelated conflict for UUID A and
       excluded from A's manual recovery without confirming B as frozen, while genuinely
       UUID-less records stay unverified."""
    import errno as errno_mod
    import signal as signal_mod

    import simbox.fabric.warm_pool as warm_pool_mod
    import simbox.turbo.freeze as turbo_freeze
    import simbox.turbo.pool as turbo_pool
    from simbox.fabric.models import BackendKind
    from simbox.fabric.warm_pool import WarmPoolActionResult, WarmPoolSlot
    from simbox.turbo.freeze import (
        drain_retained_unclosed_fds,
        thaw_intent_paths,
        write_cgroup_freeze_value,
    )

    real_close = os.close
    real_write = os.write
    real_open_cg = turbo_freeze._open_dedicated_cgroup_handles
    real_defer = turbo_freeze._defer_sigint
    real_defer_core = turbo_freeze._defer_sigint_core

    # Isolate synthetic PIDs from runner PID/PPID.
    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)

    # --- 1. PRRT_kwDOWLcHvc7ENFT3: _try_revert_freeze never writes fd_slots[1] after handoff ---
    for replace_inode in (False, True):
        cg_dir = tmp_path / f"cg-handoff-{replace_inode}"
        cg_root = cg_dir / "cgroup"
        cg_leaf = cg_root / "simbox" / "x86sim-phone"
        cg_leaf.mkdir(parents=True)
        (cg_leaf / "cgroup.procs").write_text("91001\n", encoding="utf-8")
        (cg_leaf / "cgroup.freeze").write_text("0\n", encoding="utf-8")
        (cg_leaf / "cgroup.events").write_text("populated 1\nfrozen 1\n", encoding="utf-8")

        initial_freeze_fds: list[int] = []
        revert_writes_to_initial_fd: list[int] = []
        open_calls = [0]
        block_cleanup_defer = [False]

        def _spy_open_cg(
            freeze_file: Path,
            device_name: str,
            *,
            _replace: bool = replace_inode,
            _leaf: Path = cg_leaf,
            _calls: list[int] = open_calls,
            _init_fds: list[int] = initial_freeze_fds,
            _block: list[bool] = block_cleanup_defer,
            **kw: Any,
        ) -> tuple[int, int, int, int]:
            _calls[0] += 1
            if _calls[0] == 2 and _replace:
                # Move the original cgroup aside (keeping its inode allocated) and create a
                # replacement directory at the same path with a strictly distinct inode.
                _leaf.rename(_leaf.parent / "x86sim-phone-old")
                _leaf.mkdir(parents=True)
                (_leaf / "cgroup.procs").write_text("91099\n", encoding="utf-8")
                (_leaf / "cgroup.freeze").write_text("1\n", encoding="utf-8")
                (_leaf / "cgroup.events").write_text("populated 1\nfrozen 1\n", encoding="utf-8")
            res = real_open_cg(freeze_file, device_name, **kw)
            if _calls[0] == 1:
                _init_fds.append(res[0])
            return res

        def _spy_write(
            fd: int,
            data: bytes,
            *,
            _init_fds: list[int] = initial_freeze_fds,
            _bad: list[int] = revert_writes_to_initial_fd,
            _block: list[bool] = block_cleanup_defer,
        ) -> int:
            if data == b"0\n" and fd in _init_fds:
                _bad.append(fd)
            out = real_write(fd, data)
            if data == b"1\n" and fd in _init_fds:
                # Arm cleanup deferral blocking right after the freeze write so _close_fd_slots
                # fails all 10 protected entry attempts and retains fd_slots with fd_slots[1] >= 0.
                _block[0] = True
            return out

        @contextlib.contextmanager
        def _gated_defer(
            *,
            _block: list[bool] = block_cleanup_defer,
            _calls: list[int] = open_calls,
        ) -> Iterator[None]:
            # Block cleanup deferral while still on open #1, then let reopen (#2) proceed.
            if _block[0] and _calls[0] == 1:
                raise KeyboardInterrupt("cleanup deferral blocked")
            with real_defer():
                yield

        @contextlib.contextmanager
        def _gated_defer_core(
            *,
            _block: list[bool] = block_cleanup_defer,
            _calls: list[int] = open_calls,
        ) -> Iterator[None]:
            if _block[0] and _calls[0] == 1:
                raise KeyboardInterrupt("cleanup core deferral blocked")
            with real_defer_core():
                yield

        # Use a short helper to unblock deferral once _try_revert_freeze enters reopen.
        handoff_calls = [0]

        def _spy_close_fd_slots(
            fds: list[int],
            *,
            _hc: list[int] = handoff_calls,
            _block: list[bool] = block_cleanup_defer,
            _real: Any = turbo_freeze._close_fd_slots,
            **kw: Any,
        ) -> BaseException | None:
            _hc[0] += 1
            res = _real(fds, **kw)
            if _hc[0] == 1:
                # Cleanup #1 failed all entry attempts and retained fds in _RETAINED_FD_OWNERS
                # with fds[1] still >= 0. Re-enable deferral so _try_revert_freeze can reopen.
                _block[0] = False
            return res

        try:
            with monkeypatch.context() as mp:
                mp.setattr(turbo_freeze, "_open_dedicated_cgroup_handles", _spy_open_cg)
                mp.setattr(turbo_freeze, "_defer_sigint", _gated_defer)
                mp.setattr(turbo_freeze, "_defer_sigint_core", _gated_defer_core)
                mp.setattr(turbo_freeze, "_close_fd_slots", _spy_close_fd_slots)
                mp.setattr(os, "write", _spy_write)
                with pytest.raises(KeyboardInterrupt, match="cleanup deferral blocked"):
                    write_cgroup_freeze_value(
                        cg_leaf / "cgroup.freeze",
                        "1",
                        device_name="phone",
                        cgroup_root=cg_root,
                    )
                if replace_inode:
                    # Replacement inode was NOT touched (_CgroupGoneError skipped write).
                    assert (cg_leaf / "cgroup.freeze").read_text(encoding="utf-8").strip() == "1"
                else:
                    # Original cgroup reverted via fresh identity-checked reopen handle.
                    assert (cg_leaf / "cgroup.freeze").read_text(encoding="utf-8").strip() == "0"
            assert open_calls[0] == 2
            assert revert_writes_to_initial_fd == []
        finally:
            assert drain_retained_unclosed_fds() == 0

    # --- 2. Outside #1 (pool.py:1508): Refuse to overwrite existing unusable phone.json ---
    unusable_payloads: list[tuple[str, str]] = [
        (
            "bad-starttime-pid",
            json.dumps(
                {
                    "device": "phone",
                    "method": "sigstop",
                    "frozen_at": "2026-12-15T00:00:00+00:00",
                    "pids": [
                        {"pid": 12345, "starttime": 67890},
                        {"pid": 12346, "starttime": "not-an-int"},
                    ],
                }
            ),
        ),
        ("corrupt-json", "{truncated-freeze"),
        ("empty-no-repair-marker", ""),
    ]
    for label, content in unusable_payloads:
        u_paths = SimboxPaths(home=tmp_path / f"unusable-{label}")
        u_paths.native_freeze_dir.mkdir(parents=True, exist_ok=True)
        u_state = u_paths.native_freeze_dir / "phone.json"
        u_state.write_text(content, encoding="utf-8")
        discover_called = [False]
        u_client = NativeTurboClient(paths=u_paths, list_devices_fn=lambda: [])
        with monkeypatch.context() as mp:
            mp.setattr(
                turbo_pool,
                "_discover_device_pids",
                lambda *_a, _dc=discover_called, **_kw: (_dc.__setitem__(0, True), [(55001, 55)])[
                    1
                ],
            )
            with pytest.raises(IphoneBridgeError, match="phone\\.json"):
                u_client.freeze_device("phone", exclusive_cgroup=False)
        assert discover_called[0] is False
        assert u_state.read_text(encoding="utf-8") == content

    # --- 3. Outside #2 (pool.py:1907): Guard/pre-save KeyboardInterrupt preserves recovery ---
    real_write_intent = turbo_pool._write_thaw_intent
    real_atomic_write = turbo_pool.atomic_write_json

    for ki_mode in ("guard_after_write", "guard_and_presave_fail_full_release", "presave_ki"):
        k_paths = SimboxPaths(home=tmp_path / f"guard-ki-{ki_mode}")
        k_fds: dict[int, int] = {}
        k_live: set[int] = set()
        k_sigs: list[tuple[int, int]] = []
        k_writes = [0]

        def _k_open(
            pid: int,
            *_a: Any,
            _fds: dict[int, int] = k_fds,
            _live: set[int] = k_live,
            **_kw: Any,
        ) -> int:
            fd = os.open(os.devnull, os.O_RDONLY)
            _fds[fd] = pid
            _live.add(fd)
            return fd

        def _k_send(
            fd: int,
            sig: int,
            *_a: Any,
            _fds: dict[int, int] = k_fds,
            _sigs: list[tuple[int, int]] = k_sigs,
        ) -> None:
            _sigs.append((_fds[fd], int(sig)))

        def _k_close(fd: int, *, _live: set[int] = k_live) -> None:
            _live.discard(fd)
            real_close(fd)

        def _k_intent(
            *a: Any,
            _mode: str = ki_mode,
            **kw: Any,
        ) -> Path:
            if _mode == "guard_after_write":
                real_write_intent(*a, **kw)
                raise KeyboardInterrupt("interrupted right after writing guard")
            if _mode == "guard_and_presave_fail_full_release":
                real_write_intent(*a, **kw)
                raise KeyboardInterrupt("interrupted guard with disk full")
            raise IphoneBridgeError("guard directory unwritable")

        def _k_write(
            path: Path,
            payload: Any,
            *,
            _mode: str = ki_mode,
            _wc: list[int] = k_writes,
        ) -> None:
            _wc[0] += 1
            if _wc[0] == 1:
                raise OSError(errno_mod.EIO, "provisional save failed")
            if _mode == "guard_and_presave_fail_full_release" and _wc[0] == 2:
                raise OSError(errno_mod.ENOSPC, "pre-release save failed")
            if _mode == "presave_ki" and _wc[0] == 2:
                raise KeyboardInterrupt("interrupted pre-release save")
            real_atomic_write(path, payload)

        k_client = NativeTurboClient(paths=k_paths, list_devices_fn=lambda: [])
        try:
            with monkeypatch.context() as mp:
                mp.setattr(
                    turbo_pool,
                    "_discover_device_pids",
                    lambda *_a, **_kw: [(93001, 931), (93002, 932)],
                )
                mp.setattr(turbo_pool, "_open_verified_pidfd", _k_open)
                mp.setattr(turbo_pool.signal, "pidfd_send_signal", _k_send, raising=False)
                mp.setattr(turbo_pool, "_write_thaw_intent", _k_intent)
                mp.setattr(turbo_pool, "atomic_write_json", _k_write)
                mp.setattr(k_client, "ps", lambda *_a, **_kw: {})
                mp.setattr(os, "close", _k_close)
                with pytest.raises(KeyboardInterrupt):
                    k_client.freeze_device("phone", exclusive_cgroup=False)
            assert k_live == set()
            k_state = k_paths.native_freeze_dir / "phone.json"
            k_intents = [
                p for p in thaw_intent_paths(k_paths.native_freeze_dir, "phone") if p.exists()
            ]
            if ki_mode == "guard_after_write":
                # Full stopped set saved, published guard retained, zero SIGCONT sent!
                assert not any(sig == int(signal_mod.SIGCONT) for _, sig in k_sigs)
                assert k_state.exists()
                assert k_intents
                (rec_k,) = k_client.list_frozen_devices(strict=True)
                assert rec_k.pids == ((93001, 931), (93002, 932))
                assert rec_k.thaw_recovery_needed is True
            elif ki_mode == "guard_and_presave_fail_full_release":
                # Neither guard nor pre-save succeeded cleanly -> full best-effort release ran
                # for both PIDs and retired the unneeded guard before propagating KI!
                assert (93001, int(signal_mod.SIGCONT)) in k_sigs
                assert (93002, int(signal_mod.SIGCONT)) in k_sigs
                assert not k_state.exists()
                assert not k_intents
            else:
                # Pre-release save interrupted -> recovery retry persisted full stopped PID set!
                assert not any(sig == int(signal_mod.SIGCONT) for _, sig in k_sigs)
                assert k_state.exists()
                (rec_k,) = k_client.list_frozen_devices(strict=True)
                assert rec_k.pids == ((93001, 931), (93002, 932))
        finally:
            for fd in list(k_live):
                k_live.discard(fd)
                with contextlib.suppress(OSError):
                    real_close(fd)

    # --- 4. Outside #3 (warm_pool.py:2635): Separate owner UUID from verified-frozen status ---
    udid_a = "aaaaaaaa-1111-4222-8333-aaaaaaaaaaaa"
    udid_b = "bbbbbbbb-1111-4222-8333-bbbbbbbbbbbb"
    slot_a = WarmPoolSlot(
        slot_id="slot-a",
        backend=BackendKind.LINUX_X86SIM,
        device_name="phone",
        aliases=(udid_a,),
    )
    slot_b = WarmPoolSlot(
        slot_id="slot-b",
        backend=BackendKind.LINUX_X86SIM,
        device_name="phone",
        aliases=(udid_b,),
    )
    cool_fail = WarmPoolActionResult(
        ok=False,
        action="cool",
        slot_id="slot-a",
        device_name="phone",
        backend=BackendKind.LINUX_X86SIM,
        state="warm",
        detail="Native device 'phone' is already recorded as frozen",
        data={"selected_op": "freeze", "dispatch_device": "phone"},
    )

    for rec_kind in ("embedded_recovery_b", "intent_tainted_b", "uuidless_recovery"):
        w_paths = SimboxPaths(home=tmp_path / f"wp-owner-{rec_kind}")
        w_paths.native_freeze_dir.mkdir(parents=True, exist_ok=True)
        w_state = w_paths.native_freeze_dir / "phone.json"
        rec_doc: dict[str, Any] = {
            "device": "phone",
            "method": "sigstop",
            "frozen_at": "2026-12-15T00:00:00+00:00",
            "pids": [{"pid": 94001, "starttime": 941}],
        }
        if rec_kind == "embedded_recovery_b":
            rec_doc["device_uuid"] = udid_b
            rec_doc["thaw_recovery_needed"] = True
        elif rec_kind == "intent_tainted_b":
            rec_doc["device_uuid"] = udid_b
        else:
            rec_doc["thaw_recovery_needed"] = True
        real_atomic_write(w_state, rec_doc)
        if rec_kind == "intent_tainted_b":
            raw_b = w_state.read_bytes()
            rec_b = turbo_freeze.FrozenDeviceRecord.from_dict(rec_doc)
            assert rec_b is not None
            real_write_intent(
                w_paths.native_freeze_dir,
                clean_dev="phone",
                state_file=w_state,
                record_sha256=turbo_freeze.hash_freeze_record_bytes(raw_b),
                record_fingerprint=turbo_freeze.freeze_record_fingerprint(rec_b),
                device_uuid=udid_b,
            )

        w_idx = warm_pool_index.build_x86sim_freeze_index(w_paths)
        conflict = warm_pool_mod._detect_unrelated_x86sim_freeze_conflict(
            w_paths,
            backend=BackendKind.LINUX_X86SIM,
            selected_op="freeze",
            detail=cool_fail.detail,
            target_slot=slot_a,
            dispatch_name="phone",
        )
        manual_a = warm_pool_mod._resolve_release_manual_recovery(
            w_paths,
            backend=BackendKind.LINUX_X86SIM,
            cool_res=cool_fail,
            cool_completed=False,
            cool_target_slot=slot_a,
            cool_dispatch_name="phone",
        )
        manual_b = warm_pool_mod._resolve_release_manual_recovery(
            w_paths,
            backend=BackendKind.LINUX_X86SIM,
            cool_res=cool_fail,
            cool_completed=False,
            cool_target_slot=slot_b,
            cool_dispatch_name="phone",
        )
        if rec_kind in {"embedded_recovery_b", "intent_tainted_b"}:
            # Conflict with B detected; excluded from A's recovery; B is unverified (not confirmed).
            assert conflict == udid_b
            assert manual_a is False
            assert manual_b is True
            for idx_arg in (None, w_idx):
                match = warm_pool_index.check_prior_freeze(
                    w_paths, ("phone",), frozenset({udid_b}), FreezeRecordRefs(), index=idx_arg
                )
                assert (match.confirmed, match.unverified) == (False, True)
                match = warm_pool_index.check_prior_freeze(
                    w_paths, ("phone",), frozenset({udid_a}), FreezeRecordRefs(), index=idx_arg
                )
                assert (match.confirmed, match.unverified) == (False, False)
        else:
            # Genuinely UUID-less record stays unverified for everyone.
            assert conflict is None
            assert manual_a is True
            assert manual_b is True
            for idx_arg in (None, w_idx):
                match = warm_pool_index.check_prior_freeze(
                    w_paths, ("phone",), frozenset({udid_a}), FreezeRecordRefs(), index=idx_arg
                )
                assert (match.confirmed, match.unverified) == (False, True)


def test_round84_ambiguous_indexed_owner_double_ki_retry_and_surviving_copy_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R84 Outside #1-#3:
    1. A damaged (or cleared) freeze record whose same-filename thaw intent lists UUID B plus
       a UUID-less retained guard yields owner_uuid=None on BOTH direct and indexed lookups so
       expected owner A retains an unverified recovery result while B keeps tainted tracking.
    2. A second KeyboardInterrupt during the pre-release recovery save retry uses identical
       cancellation bookkeeping: keeping a published record (zero SIGCONT) or falling through
       to best-effort release before propagating KeyboardInterrupt if nothing was published.
    3. When rollback is cancelled during guard publication and resumes all PIDs while a
       sibling copy of the same freeze record survives on disk, cleanup retains the guard so
       strict listing still reports thaw_recovery_needed=True on the surviving copy."""
    import errno as errno_mod
    import signal as signal_mod

    import simbox.turbo.pool as turbo_pool
    from simbox.turbo.freeze import thaw_intent_paths

    real_close = os.close
    real_write_intent = turbo_pool._write_thaw_intent
    real_atomic_write = turbo_pool.atomic_write_json

    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)

    # --- 1. Outside #1 (warm_pool.py:2618-2624): Ambiguous mixed-UUID intent parity ---
    udid_a = "aaaaaaaa-1111-4222-8333-aaaaaaaaaaaa"
    udid_b = "bbbbbbbb-1111-4222-8333-bbbbbbbbbbbb"
    for file_kind in ("damaged", "cleared_tombstone"):
        amb_paths = SimboxPaths(home=tmp_path / f"amb-{file_kind}")
        amb_paths.native_freeze_dir.mkdir(parents=True, exist_ok=True)
        amb_state = amb_paths.native_freeze_dir / "phone.json"
        if file_kind == "damaged":
            amb_state.write_text("{corrupt-freeze-record", encoding="utf-8")
        else:
            amb_state.write_text(
                json.dumps(
                    {
                        "device": "phone",
                        "thawed": True,
                        "thawed_at": "2026-12-15T00:00:00+00:00",
                    }
                ),
                encoding="utf-8",
            )
        primary_intent, _ = thaw_intent_paths(amb_paths.native_freeze_dir, "phone")
        primary_intent.write_text(
            json.dumps(
                {
                    "device": "phone",
                    "device_uuid": udid_b,
                    "state_filename": "phone.json",
                    "record_sha256": "1" * 64,
                    "record_fingerprint": "2" * 64,
                    "started_at": "2026-12-15T00:00:00+00:00",
                    "retained_records": [
                        {
                            "device_uuid": None,
                            "record_sha256": "3" * 64,
                            "record_fingerprint": "4" * 64,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        amb_idx = warm_pool_index.build_x86sim_freeze_index(amb_paths)
        direct_status = warm_pool_index.lookup_x86sim_freeze_record_status(amb_paths, "phone")
        assert direct_status == (True, False, None, False)
        assert amb_idx.by_name["phone"] == direct_status
        assert "phone.json" not in amb_idx.tainted_basename_owners
        assert amb_idx.tainted_uuid_basenames.get(udid_b) == ("phone.json",)
        for idx_arg in (None, amb_idx):
            match = warm_pool_index.check_prior_freeze(
                amb_paths, ("phone",), frozenset({udid_a}), FreezeRecordRefs(), index=idx_arg
            )
            assert (match.confirmed, match.unverified) == (False, True)
        check_a = warm_pool_index.check_prior_freeze(
            amb_paths, ["phone"], frozenset({udid_a}), FreezeRecordRefs(), index=amb_idx
        )
        assert check_a.confirmed is False
        assert check_a.unverified is True

    # --- 2. Outside #2 (pool.py:1963): Double KI during recovery save retry ---
    for retry_publishes in (False, True):
        r_paths = SimboxPaths(home=tmp_path / f"double-ki-{retry_publishes}")
        r_fds: dict[int, int] = {}
        r_live: set[int] = set()
        r_sigs: list[tuple[int, int]] = []
        r_writes = [0]

        def _r_open(
            pid: int,
            *_a: Any,
            _fds: dict[int, int] = r_fds,
            _live: set[int] = r_live,
            **_kw: Any,
        ) -> int:
            fd = os.open(os.devnull, os.O_RDONLY)
            _fds[fd] = pid
            _live.add(fd)
            return fd

        def _r_send(
            fd: int,
            sig: int,
            *_a: Any,
            _fds: dict[int, int] = r_fds,
            _sigs: list[tuple[int, int]] = r_sigs,
        ) -> None:
            _sigs.append((_fds[fd], int(sig)))

        def _r_close(fd: int, *, _live: set[int] = r_live) -> None:
            _live.discard(fd)
            real_close(fd)

        def _r_write(
            path: Path,
            payload: Any,
            *,
            _pub: bool = retry_publishes,
            _wc: list[int] = r_writes,
        ) -> None:
            _wc[0] += 1
            if _wc[0] == 1:
                raise OSError(errno_mod.EIO, "provisional save failed")
            if _wc[0] == 2:
                raise KeyboardInterrupt("first pre-release save interrupted")
            if _wc[0] == 3:
                if _pub:
                    real_atomic_write(path, payload)
                raise KeyboardInterrupt("second pre-release save retry interrupted")
            real_atomic_write(path, payload)

        r_client = NativeTurboClient(paths=r_paths, list_devices_fn=lambda: [])
        try:
            with monkeypatch.context() as mp:
                mp.setattr(
                    turbo_pool,
                    "_discover_device_pids",
                    lambda *_a, **_kw: [(95001, 951), (95002, 952)],
                )
                mp.setattr(turbo_pool, "_open_verified_pidfd", _r_open)
                mp.setattr(turbo_pool.signal, "pidfd_send_signal", _r_send, raising=False)
                mp.setattr(
                    turbo_pool,
                    "_write_thaw_intent",
                    lambda *_a, **_kw: (_ for _ in ()).throw(
                        IphoneBridgeError("guard write failed")
                    ),
                )
                mp.setattr(turbo_pool, "atomic_write_json", _r_write)
                mp.setattr(r_client, "ps", lambda *_a, **_kw: {})
                mp.setattr(os, "close", _r_close)
                with pytest.raises(KeyboardInterrupt, match="first pre-release save interrupted"):
                    r_client.freeze_device("phone", exclusive_cgroup=False)
            assert r_live == set()
            r_state = r_paths.native_freeze_dir / "phone.json"
            if retry_publishes:
                # Retry published phone.json before the second KI -> kept without SIGCONT.
                assert not any(sig == int(signal_mod.SIGCONT) for _, sig in r_sigs)
                assert r_state.exists()
                (rec_r,) = r_client.list_frozen_devices(strict=True)
                assert rec_r.pids == ((95001, 951), (95002, 952))
            else:
                # Nothing published -> fell through to best-effort release of both stopped PIDs!
                assert (95001, int(signal_mod.SIGCONT)) in r_sigs
                assert (95002, int(signal_mod.SIGCONT)) in r_sigs
                assert not r_state.exists()
        finally:
            for fd in list(r_live):
                r_live.discard(fd)
                with contextlib.suppress(OSError):
                    real_close(fd)

    # --- 3. Outside #3 (pool.py:2073): Keep guard for surviving sibling copy on cancel ---
    s_paths = SimboxPaths(home=tmp_path / "surviving-copy-guard")
    s_fds: dict[int, int] = {}
    s_live: set[int] = set()
    s_sigs: list[tuple[int, int]] = []
    s_writes = [0]
    copy_state = s_paths.native_freeze_dir / "copy.json"

    def _s_open(pid: int, *_a: Any, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        s_fds[fd] = pid
        s_live.add(fd)
        return fd

    def _s_send(fd: int, sig: int, *_a: Any) -> None:
        s_sigs.append((s_fds[fd], int(sig)))

    def _s_close(fd: int) -> None:
        s_live.discard(fd)
        real_close(fd)

    def _s_write(path: Path, payload: Any) -> None:
        s_writes[0] += 1
        if s_writes[0] == 1:
            # Simulate an identical sibling freeze copy already on disk before provisional fail.
            real_atomic_write(copy_state, payload)
            raise OSError(errno_mod.EIO, "provisional save failed")
        raise OSError(errno_mod.ENOSPC, "pre-release save failed")

    def _s_intent(*a: Any, **kw: Any) -> Path:
        real_write_intent(*a, **kw)
        raise KeyboardInterrupt("guard write interrupted before return")

    s_client = NativeTurboClient(paths=s_paths, list_devices_fn=lambda: [])
    try:
        with monkeypatch.context() as mp:
            mp.setattr(
                turbo_pool,
                "_discover_device_pids",
                lambda *_a, **_kw: [(96001, 961), (96002, 962)],
            )
            mp.setattr(turbo_pool, "_open_verified_pidfd", _s_open)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _s_send, raising=False)
            mp.setattr(turbo_pool, "_write_thaw_intent", _s_intent)
            mp.setattr(turbo_pool, "atomic_write_json", _s_write)
            mp.setattr(s_client, "ps", lambda *_a, **_kw: {})
            mp.setattr(os, "close", _s_close)
            with pytest.raises(KeyboardInterrupt, match="guard write interrupted before return"):
                s_client.freeze_device("phone", exclusive_cgroup=False)
        assert s_live == set()
        assert (96001, int(signal_mod.SIGCONT)) in s_sigs
        assert (96002, int(signal_mod.SIGCONT)) in s_sigs
        assert not (s_paths.native_freeze_dir / "phone.json").exists()
        assert copy_state.exists()
        # Guard must still exist for copy.json and strict listing must mark recovery needed!
        assert [p for p in thaw_intent_paths(s_paths.native_freeze_dir, "phone") if p.exists()]
        (rec_copy,) = s_client.list_frozen_devices(strict=True)
        assert rec_copy.thaw_recovery_needed is True
    finally:
        for fd in list(s_live):
            s_live.discard(fd)
            with contextlib.suppress(OSError):
                real_close(fd)


def test_round85_rollback_readback_cancellation_keeps_recovery_active(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R85 PRRT_kwDOWLcHvc7ENn63:
    A second KeyboardInterrupt or real SIGINT during _read_bounded_json_file() read-back
    in _rollback_freeze() must not escape recovery:
    1. When phone.json was already published before the first KI and read-back is hit by a
       second KI or real SIGINT, read-back confirms the record and keeps it without SIGCONT.
    2. When phone.json was NOT published and read-back is interrupted once (or on every read
       plus retry), rollback still proceeds to the retry or best-effort release before
       propagating KeyboardInterrupt."""
    import errno as errno_mod
    import signal as signal_mod

    import simbox.turbo.pool as turbo_pool

    real_close = os.close
    real_atomic_write = turbo_pool.atomic_write_json
    real_read_bounded = turbo_pool._read_bounded_json_file

    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)

    # Ensure real SIGINT delivers KeyboardInterrupt during this test even under background runners.
    orig_sigint = signal_mod.getsignal(signal_mod.SIGINT)
    orig_sigmask = (
        signal_mod.pthread_sigmask(signal_mod.SIG_BLOCK, set())
        if hasattr(signal_mod, "pthread_sigmask")
        else None
    )
    signal_mod.signal(signal_mod.SIGINT, signal_mod.default_int_handler)
    if hasattr(signal_mod, "pthread_sigmask"):
        signal_mod.pthread_sigmask(signal_mod.SIG_UNBLOCK, {signal_mod.SIGINT})

    try:
        for mode in (
            "published_readback_ki",
            "published_readback_real_sigint",
            "absent_readback_real_sigint",
            "absent_readback_ki_retry_saves",
            "absent_readback_confirmed_falls_back_to_release",
            "published_readback_inconclusive_keeps_record",
        ):
            paths = SimboxPaths(home=tmp_path / f"rb-{mode}")
            fds: dict[int, int] = {}
            live: set[int] = set()
            sigs: list[tuple[int, int]] = []
            writes = [0]
            reads = [0]

            def _open_fn(
                pid: int,
                *_a: Any,
                _fds: dict[int, int] = fds,
                _live: set[int] = live,
                **_kw: Any,
            ) -> int:
                fd = os.open(os.devnull, os.O_RDONLY)
                _fds[fd] = pid
                _live.add(fd)
                return fd

            def _send_fn(
                fd: int,
                sig: int,
                *_a: Any,
                _fds: dict[int, int] = fds,
                _sigs: list[tuple[int, int]] = sigs,
            ) -> None:
                _sigs.append((_fds[fd], int(sig)))

            def _close_fn(fd: int, *, _live: set[int] = live) -> None:
                _live.discard(fd)
                real_close(fd)

            def _write_fn(
                path: Path,
                payload: Any,
                *,
                _mode: str = mode,
                _wc: list[int] = writes,
            ) -> None:
                _wc[0] += 1
                if _wc[0] == 1:
                    raise OSError(errno_mod.EIO, "provisional save failed")
                if _wc[0] == 2:
                    if _mode in {
                        "published_readback_ki",
                        "published_readback_real_sigint",
                        "published_readback_inconclusive_keeps_record",
                    }:
                        real_atomic_write(path, payload)
                    raise KeyboardInterrupt("first pre-release save interrupted")
                if _wc[0] == 3 and _mode == "absent_readback_confirmed_falls_back_to_release":
                    raise KeyboardInterrupt("second pre-release save interrupted")
                real_atomic_write(path, payload)

            def _read_fn(
                path: Path,
                *,
                max_bytes: int,
                raise_on_io_error: bool = False,
                _mode: str = mode,
                _rc: list[int] = reads,
            ) -> dict[str, Any]:
                _rc[0] += 1
                if (
                    _mode
                    in {
                        "published_readback_real_sigint",
                        "absent_readback_real_sigint",
                    }
                    and _rc[0] == 1
                ):
                    # Raise real SIGINT while inside defer_sigint() — must be deferred until
                    # read-back finishes and outcome is captured on the first attempt!
                    signal_mod.raise_signal(signal_mod.SIGINT)
                    return real_read_bounded(
                        path, max_bytes=max_bytes, raise_on_io_error=raise_on_io_error
                    )
                if _mode == "published_readback_ki" and _rc[0] == 1:
                    raise KeyboardInterrupt("injected KI during read-back #1")
                if _mode == "absent_readback_ki_retry_saves" and _rc[0] == 1:
                    raise KeyboardInterrupt("injected KI during absent read-back #1")
                if _mode == "absent_readback_confirmed_falls_back_to_release" and _rc[0] in {1, 3}:
                    raise KeyboardInterrupt(f"transient KI during absent read-back #{_rc[0]}")
                if _mode == "published_readback_inconclusive_keeps_record":
                    raise KeyboardInterrupt(f"persistent KI during read-back #{_rc[0]}")
                return real_read_bounded(
                    path, max_bytes=max_bytes, raise_on_io_error=raise_on_io_error
                )

            client = NativeTurboClient(paths=paths, list_devices_fn=lambda: [])
            try:
                with monkeypatch.context() as mp:
                    mp.setattr(
                        turbo_pool,
                        "_discover_device_pids",
                        lambda *_a, **_kw: [(97001, 971), (97002, 972)],
                    )
                    mp.setattr(turbo_pool, "_open_verified_pidfd", _open_fn)
                    mp.setattr(turbo_pool.signal, "pidfd_send_signal", _send_fn, raising=False)
                    mp.setattr(
                        turbo_pool,
                        "_write_thaw_intent",
                        lambda *_a, **_kw: (_ for _ in ()).throw(
                            IphoneBridgeError("guard unwritable")
                        ),
                    )
                    mp.setattr(turbo_pool, "atomic_write_json", _write_fn)
                    mp.setattr(turbo_pool, "_read_bounded_json_file", _read_fn)
                    mp.setattr(client, "ps", lambda *_a, **_kw: {})
                    mp.setattr(os, "close", _close_fn)
                    with pytest.raises(KeyboardInterrupt, match="first pre-release save"):
                        client.freeze_device("phone", exclusive_cgroup=False)
                assert live == set()
                state_path = paths.native_freeze_dir / "phone.json"
                if mode in {"published_readback_real_sigint", "absent_readback_real_sigint"}:
                    assert reads[0] == 1
                if mode in {
                    "published_readback_ki",
                    "published_readback_real_sigint",
                    "published_readback_inconclusive_keeps_record",
                }:
                    # CR R86 PRRT_kwDOWLcHvc7EN0fY & PRRT_kwDOWLcHvc7EN0fS: Confirmed match or
                    # inconclusive read-back must prevent a second pre-release save and never
                    # start an unguarded release.
                    assert writes[0] == 2
                    assert not any(sig == int(signal_mod.SIGCONT) for _, sig in sigs)
                    assert state_path.exists()
                    (rec,) = client.list_frozen_devices(strict=True)
                    assert rec.pids == ((97001, 971), (97002, 972))
                elif mode == "absent_readback_confirmed_falls_back_to_release":
                    # Confirmed absence on both saves -> best-effort release resumed BOTH PIDs!
                    assert writes[0] == 3
                    assert (97001, int(signal_mod.SIGCONT)) in sigs
                    assert (97002, int(signal_mod.SIGCONT)) in sigs
                    assert not state_path.exists()
                else:
                    # Confirmed absent after first KI -> retry saved full stopped set (writes==3).
                    assert writes[0] == 3
                    assert not any(sig == int(signal_mod.SIGCONT) for _, sig in sigs)
                    assert state_path.exists()
                    (rec,) = client.list_frozen_devices(strict=True)
                    assert rec.pids == ((97001, 971), (97002, 972))
            finally:
                for fd in list(live):
                    live.discard(fd)
                    with contextlib.suppress(OSError):
                        real_close(fd)
    finally:
        signal_mod.signal(signal_mod.SIGINT, orig_sigint)
        if orig_sigmask is not None and signal_mod.SIGINT in orig_sigmask:
            signal_mod.pthread_sigmask(signal_mod.SIG_BLOCK, {signal_mod.SIGINT})


def test_round86_inconclusive_post_release_and_gap_cancellation_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R86 PRRT_kwDOWLcHvc7EN0fS and PRRT_kwDOWLcHvc7EN0fV:
    1. An OSError/unreadable read-back after a failed pre-release save is inconclusive (not
       absent), so rollback retains stopped PIDs and any published record without unguarded
       SIGCONT.
    2. An inconclusive post-release read-back after a guarded rollback resumes PIDs preserves
       both the unverified state file and the thaw-intent guard on disk.
    3. A cancellation arriving in the transition gap right after a failed pre-release save
       breaks out of the save loop is captured so best-effort release still runs before
       propagating KeyboardInterrupt."""
    import errno as errno_mod
    import signal as signal_mod

    import simbox.turbo.pool as turbo_pool
    from simbox.turbo.freeze import thaw_intent_paths

    real_close = os.close
    real_atomic_write = turbo_pool.atomic_write_json

    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)

    # --- 1. PRRT_kwDOWLcHvc7EN0fS: OSError during pre-release read-back is inconclusive ---
    inc_paths = SimboxPaths(home=tmp_path / "inc-oserror")
    inc_fds: dict[int, int] = {}
    inc_live: set[int] = set()
    inc_sigs: list[tuple[int, int]] = []
    inc_writes = [0]

    def _inc_open(pid: int, *_a: Any, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        inc_fds[fd] = pid
        inc_live.add(fd)
        return fd

    def _inc_send(fd: int, sig: int, *_a: Any) -> None:
        inc_sigs.append((inc_fds[fd], int(sig)))

    def _inc_close(fd: int) -> None:
        inc_live.discard(fd)
        real_close(fd)

    def _inc_write(path: Path, payload: Any) -> None:
        inc_writes[0] += 1
        if inc_writes[0] == 1:
            raise OSError(errno_mod.EIO, "provisional save failed")
        # Publish phone.json then raise OSError (e.g. post-rename fsync failure).
        real_atomic_write(path, payload)
        raise OSError(errno_mod.EIO, "post-rename sync failed")

    inc_client = NativeTurboClient(paths=inc_paths, list_devices_fn=lambda: [])
    try:
        with monkeypatch.context() as mp:
            mp.setattr(
                turbo_pool,
                "_discover_device_pids",
                lambda *_a, **_kw: [(98001, 981), (98002, 982)],
            )
            mp.setattr(turbo_pool, "_open_verified_pidfd", _inc_open)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _inc_send, raising=False)
            mp.setattr(
                turbo_pool,
                "_write_thaw_intent",
                lambda *_a, **_kw: (_ for _ in ()).throw(IphoneBridgeError("guard unwritable")),
            )
            mp.setattr(turbo_pool, "atomic_write_json", _inc_write)
            mp.setattr(
                turbo_pool,
                "_read_bounded_json_file",
                lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno_mod.EACCES, "read denied")),
            )
            mp.setattr(inc_client, "ps", lambda *_a, **_kw: {})
            mp.setattr(os, "close", _inc_close)
            with pytest.raises(IphoneBridgeError, match="Failed to save freeze metadata"):
                inc_client.freeze_device("phone", exclusive_cgroup=False)
        assert inc_live == set()
        assert not any(sig == int(signal_mod.SIGCONT) for _, sig in inc_sigs)
        assert (inc_paths.native_freeze_dir / "phone.json").exists()
        (inc_rec,) = inc_client.list_frozen_devices(strict=True)
        assert inc_rec.pids == ((98001, 981), (98002, 982))
    finally:
        for fd in list(inc_live):
            inc_live.discard(fd)
            with contextlib.suppress(OSError):
                real_close(fd)

    # --- 2. PRRT_kwDOWLcHvc7EN0fS & PRRT_kwDOWLcHvc7EODtN: Inconclusive post-release read-back
    # keeps BOTH an existing phone.json record AND the thaw-intent guard on disk ---
    post_paths = SimboxPaths(home=tmp_path / "post-inconclusive")
    post_fds: dict[int, int] = {}
    post_live: set[int] = set()
    post_sigs: list[tuple[int, int]] = []
    post_payload_box: list[Any] = []
    post_probe_called = [False]
    post_state_file = post_paths.native_freeze_dir / "phone.json"

    def _post_open(pid: int, *_a: Any, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        post_fds[fd] = pid
        post_live.add(fd)
        return fd

    def _post_send(fd: int, sig: int, *_a: Any) -> None:
        post_sigs.append((post_fds[fd], int(sig)))
        if sig == signal_mod.SIGCONT and post_payload_box and not post_state_file.exists():
            # Publish phone.json after disk_record=None was established so the post-release
            # verification path actually invokes _probe_freeze_record_on_disk() against a real file.
            real_atomic_write(post_state_file, post_payload_box[0])

    def _post_close(fd: int) -> None:
        post_live.discard(fd)
        real_close(fd)

    def _post_write(path: Path, payload: Any) -> None:
        post_payload_box.append(payload)
        # Fail provisional save before rename so disk_record is None at rollback entry.
        raise OSError(errno_mod.EIO, "provisional save failed")

    def _post_read(*_a: Any, **_kw: Any) -> dict[str, Any]:
        post_probe_called[0] = True
        raise OSError(errno_mod.EIO, "post-release read failed")

    post_client = NativeTurboClient(paths=post_paths, list_devices_fn=lambda: [])
    try:
        with monkeypatch.context() as mp:
            mp.setattr(
                turbo_pool,
                "_discover_device_pids",
                lambda *_a, **_kw: [(98101, 983), (98102, 984)],
            )
            mp.setattr(turbo_pool, "_open_verified_pidfd", _post_open)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _post_send, raising=False)
            mp.setattr(turbo_pool, "atomic_write_json", _post_write)
            mp.setattr(turbo_pool, "_read_bounded_json_file", _post_read)
            mp.setattr(post_client, "ps", lambda *_a, **_kw: {})
            mp.setattr(os, "close", _post_close)
            with pytest.raises(IphoneBridgeError, match="Failed to save freeze metadata"):
                post_client.freeze_device("phone", exclusive_cgroup=False)
        assert post_live == set()
        assert post_probe_called[0] is True
        assert (98101, int(signal_mod.SIGCONT)) in post_sigs
        assert (98102, int(signal_mod.SIGCONT)) in post_sigs
        # Post-release read-back was inconclusive -> BOTH phone.json AND guard MUST remain!
        assert post_state_file.exists()
        assert [p for p in thaw_intent_paths(post_paths.native_freeze_dir, "phone") if p.exists()]
    finally:
        for fd in list(post_live):
            post_live.discard(fd)
            with contextlib.suppress(OSError):
                real_close(fd)

    # --- 3. PRRT_kwDOWLcHvc7EN0fV: Gap KI between failed save loop and best-effort release ---
    gap_paths = SimboxPaths(home=tmp_path / "gap-ki-release")
    gap_fds: dict[int, int] = {}
    gap_live: set[int] = set()
    gap_sigs: list[tuple[int, int]] = []
    gap_writes = [0]
    gap_ki_injected = [False]
    real_warn = turbo_pool.logger.warning

    def _gap_open(pid: int, *_a: Any, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        gap_fds[fd] = pid
        gap_live.add(fd)
        return fd

    def _gap_send(fd: int, sig: int, *_a: Any) -> None:
        gap_sigs.append((gap_fds[fd], int(sig)))

    def _gap_close(fd: int) -> None:
        gap_live.discard(fd)
        real_close(fd)

    def _gap_write(path: Path, payload: Any) -> None:
        gap_writes[0] += 1
        if gap_writes[0] == 1:
            raise OSError(errno_mod.EIO, "provisional save failed")
        if gap_writes[0] == 2:
            raise KeyboardInterrupt("first pre-release save interrupted")
        raise OSError(errno_mod.ENOSPC, "second pre-release save disk full")

    def _gap_warn(msg: str, *args: Any, **kwargs: Any) -> None:
        real_warn(msg, *args, **kwargs)
        if "attempting best-effort release" in msg and not gap_ki_injected[0]:
            gap_ki_injected[0] = True
            raise KeyboardInterrupt("gap interrupt before best-effort release")

    gap_client = NativeTurboClient(paths=gap_paths, list_devices_fn=lambda: [])
    try:
        with monkeypatch.context() as mp:
            mp.setattr(
                turbo_pool,
                "_discover_device_pids",
                lambda *_a, **_kw: [(98201, 985), (98202, 986)],
            )
            mp.setattr(turbo_pool, "_open_verified_pidfd", _gap_open)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _gap_send, raising=False)
            mp.setattr(
                turbo_pool,
                "_write_thaw_intent",
                lambda *_a, **_kw: (_ for _ in ()).throw(IphoneBridgeError("guard unwritable")),
            )
            mp.setattr(turbo_pool, "atomic_write_json", _gap_write)
            mp.setattr(turbo_pool.logger, "warning", _gap_warn)
            mp.setattr(gap_client, "ps", lambda *_a, **_kw: {})
            mp.setattr(os, "close", _gap_close)
            with pytest.raises(KeyboardInterrupt, match="first pre-release save interrupted"):
                gap_client.freeze_device("phone", exclusive_cgroup=False)
        assert gap_ki_injected[0] is True
        assert gap_live == set()
        # Even with KI injected in the save->release transition gap, BOTH stopped PIDs resumed!
        assert (98201, int(signal_mod.SIGCONT)) in gap_sigs
        assert (98202, int(signal_mod.SIGCONT)) in gap_sigs
        assert not (gap_paths.native_freeze_dir / "phone.json").exists()
    finally:
        for fd in list(gap_live):
            gap_live.discard(fd)
            with contextlib.suppress(OSError):
                real_close(fd)

    # --- 4. PRRT_kwDOWLcHvc7EN0fV / r4924793473: KI right before release begins still runs ---
    handoff_paths = SimboxPaths(home=tmp_path / "gap-handoff-ki-release")
    handoff_fds: dict[int, int] = {}
    handoff_live: set[int] = set()
    handoff_sigs: list[tuple[int, int]] = []
    handoff_thaw_calls = [0]

    def _ho_open(pid: int, *_a: Any, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        handoff_fds[fd] = pid
        handoff_live.add(fd)
        return fd

    def _ho_send(fd: int, sig: int, *_a: Any) -> None:
        handoff_sigs.append((handoff_fds[fd], int(sig)))

    def _ho_close(fd: int) -> None:
        handoff_live.discard(fd)
        real_close(fd)

    ho_client = NativeTurboClient(paths=handoff_paths, list_devices_fn=lambda: [])
    real_best_effort = ho_client._thaw_record_best_effort

    def _ho_best_effort(*a: Any, **kw: Any) -> bool:
        handoff_thaw_calls[0] += 1
        if handoff_thaw_calls[0] == 1:
            # Simulate SIGINT arriving right at the handoff into _thaw_record_best_effort
            # before any PID has been resumed.
            raise KeyboardInterrupt("interrupted right at release handoff")
        return real_best_effort(*a, **kw)

    try:
        with monkeypatch.context() as mp:
            mp.setattr(
                turbo_pool,
                "_discover_device_pids",
                lambda *_a, **_kw: [(98301, 987), (98302, 988)],
            )
            mp.setattr(turbo_pool, "_open_verified_pidfd", _ho_open)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _ho_send, raising=False)
            mp.setattr(
                turbo_pool,
                "_write_thaw_intent",
                lambda *_a, **_kw: (_ for _ in ()).throw(IphoneBridgeError("guard unwritable")),
            )
            mp.setattr(
                turbo_pool,
                "atomic_write_json",
                lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno_mod.ENOSPC, "disk full")),
            )
            mp.setattr(ho_client, "_thaw_record_best_effort", _ho_best_effort)
            mp.setattr(ho_client, "ps", lambda *_a, **_kw: {})
            mp.setattr(os, "close", _ho_close)
            with pytest.raises(KeyboardInterrupt, match="interrupted right at release handoff"):
                ho_client.freeze_device("phone", exclusive_cgroup=False)
        assert handoff_thaw_calls[0] == 2
        assert handoff_live == set()
        # Even when KI hits right at the release handoff and disk is full, BOTH PIDs resume!
        assert (98301, int(signal_mod.SIGCONT)) in handoff_sigs
        assert (98302, int(signal_mod.SIGCONT)) in handoff_sigs
        assert not (handoff_paths.native_freeze_dir / "phone.json").exists()
    finally:
        for fd in list(handoff_live):
            handoff_live.discard(fd)
            with contextlib.suppress(OSError):
                real_close(fd)


def test_round88_partial_release_interrupt_resumes_only_outstanding_pids(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R88 PRRT_kwDOWLcHvc7EOTgo:
    1. When a KeyboardInterrupt escapes _thaw_record_best_effort() after PID A has resumed
       (and disk is full so recovery write would fail), _rollback_unguarded_pre_release()
       releases ONLY outstanding PID B without re-signaling PID A, then propagates KI.
    2. When all recorded PIDs are already in resumed_out when the interrupt fires, no PID is
       signaled a second time before KeyboardInterrupt propagates."""
    import errno as errno_mod
    import signal as signal_mod

    import simbox.turbo.pool as turbo_pool

    real_close = os.close
    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)

    for interrupt_after_count in (1, 2):
        paths = SimboxPaths(home=tmp_path / f"partial-rel-{interrupt_after_count}")
        fds: dict[int, int] = {}
        live: set[int] = set()
        sigs: list[tuple[int, int]] = []
        thaw_calls = [0]

        def _open_fn(
            pid: int,
            *_a: Any,
            _fds: dict[int, int] = fds,
            _live: set[int] = live,
            **_kw: Any,
        ) -> int:
            fd = os.open(os.devnull, os.O_RDONLY)
            _fds[fd] = pid
            _live.add(fd)
            return fd

        def _send_fn(
            fd: int,
            sig: int,
            *_a: Any,
            _fds: dict[int, int] = fds,
            _sigs: list[tuple[int, int]] = sigs,
        ) -> None:
            _sigs.append((_fds[fd], int(sig)))

        def _close_fn(fd: int, *, _live: set[int] = live) -> None:
            _live.discard(fd)
            real_close(fd)

        client = NativeTurboClient(paths=paths, list_devices_fn=lambda: [])
        real_best_effort = client._thaw_record_best_effort

        def _partial_best_effort(
            rec: Any,
            *a: Any,
            _calls: list[int] = thaw_calls,
            _after: int = interrupt_after_count,
            _real: Any = real_best_effort,
            **kw: Any,
        ) -> bool:
            _calls[0] += 1
            if _calls[0] == 1:
                from dataclasses import replace as dc_replace

                # Simulate resuming the first _after PID(s) and then taking a KeyboardInterrupt
                # at the loop boundary before _thaw_record_best_effort() returns.
                partial_rec = dc_replace(rec, pids=rec.pids[:_after])
                _real(partial_rec, *a, **kw)
                raise KeyboardInterrupt(f"loop boundary KI after {_after} PID(s)")
            return bool(_real(rec, *a, **kw))

        try:
            with monkeypatch.context() as mp:
                mp.setattr(
                    turbo_pool,
                    "_discover_device_pids",
                    lambda *_a, **_kw: [(98401, 989), (98402, 990)],
                )
                mp.setattr(turbo_pool, "_open_verified_pidfd", _open_fn)
                mp.setattr(turbo_pool.signal, "pidfd_send_signal", _send_fn, raising=False)
                mp.setattr(
                    turbo_pool,
                    "_write_thaw_intent",
                    lambda *_a, **_kw: (_ for _ in ()).throw(IphoneBridgeError("guard unwritable")),
                )
                mp.setattr(
                    turbo_pool,
                    "atomic_write_json",
                    lambda *_a, **_kw: (_ for _ in ()).throw(
                        OSError(errno_mod.ENOSPC, "disk full")
                    ),
                )
                mp.setattr(client, "_thaw_record_best_effort", _partial_best_effort)
                mp.setattr(client, "ps", lambda *_a, **_kw: {})
                mp.setattr(os, "close", _close_fn)
                with pytest.raises(KeyboardInterrupt, match="loop boundary KI"):
                    client.freeze_device("phone", exclusive_cgroup=False)
            assert live == set()
            cont_pids = [pid for pid, sig in sigs if sig == int(signal_mod.SIGCONT)]
            # Both PIDs MUST be resumed, and NEITHER PID may be signaled more than once!
            assert cont_pids == [98401, 98402]
            expected_calls = 2 if interrupt_after_count == 1 else 1
            assert thaw_calls[0] == expected_calls
            assert not (paths.native_freeze_dir / "phone.json").exists()
        finally:
            for fd in list(live):
                live.discard(fd)
                with contextlib.suppress(OSError):
                    real_close(fd)

    # 3. Non-prefix case (CR R89 nitpick): PID A's first SIGCONT fails with OSError while PID B
    # succeeds into resumed_out, then KeyboardInterrupt escapes -> retry signals ONLY PID A and
    # does NOT re-signal PID B!
    np_paths = SimboxPaths(home=tmp_path / "partial-rel-non-prefix")
    np_fds: dict[int, int] = {}
    np_live: set[int] = set()
    np_sigs: list[tuple[int, int]] = []
    np_fail_a_once = [True]
    np_thaw_calls = [0]

    def _np_open(pid: int, *_a: Any, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        np_fds[fd] = pid
        np_live.add(fd)
        return fd

    def _np_send(fd: int, sig: int, *_a: Any) -> None:
        pid = np_fds[fd]
        np_sigs.append((pid, int(sig)))
        if pid == 98411 and sig == signal_mod.SIGCONT and np_fail_a_once[0]:
            np_fail_a_once[0] = False
            raise OSError(errno_mod.EPERM, "transient SIGCONT EPERM on PID A")

    def _np_close(fd: int) -> None:
        np_live.discard(fd)
        real_close(fd)

    np_client = NativeTurboClient(paths=np_paths, list_devices_fn=lambda: [])
    real_np_best = np_client._thaw_record_best_effort

    def _np_best_effort(rec: Any, *a: Any, **kw: Any) -> bool:
        np_thaw_calls[0] += 1
        res = bool(real_np_best(rec, *a, **kw))
        if np_thaw_calls[0] == 1:
            raise KeyboardInterrupt("escape after non-prefix PID B resumed")
        return res

    try:
        with monkeypatch.context() as mp:
            mp.setattr(
                turbo_pool,
                "_discover_device_pids",
                lambda *_a, **_kw: [(98411, 991), (98412, 992)],
            )
            mp.setattr(turbo_pool, "_open_verified_pidfd", _np_open)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _np_send, raising=False)
            mp.setattr(
                turbo_pool,
                "_write_thaw_intent",
                lambda *_a, **_kw: (_ for _ in ()).throw(IphoneBridgeError("guard unwritable")),
            )
            mp.setattr(
                turbo_pool,
                "atomic_write_json",
                lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno_mod.ENOSPC, "disk full")),
            )
            mp.setattr(np_client, "_thaw_record_best_effort", _np_best_effort)
            mp.setattr(np_client, "ps", lambda *_a, **_kw: {})
            mp.setattr(os, "close", _np_close)
            with pytest.raises(KeyboardInterrupt, match="non-prefix PID B"):
                np_client.freeze_device("phone", exclusive_cgroup=False)
        assert np_live == set()
        assert np_thaw_calls[0] == 2
        cont_pids = [pid for pid, sig in np_sigs if sig == int(signal_mod.SIGCONT)]
        # Attempt 1 tried A (EPERM) then resumed B; retry signaled ONLY A (never B again!).
        assert cont_pids == [98411, 98412, 98411]
        assert not (np_paths.native_freeze_dir / "phone.json").exists()
    finally:
        for fd in list(np_live):
            np_live.discard(fd)
            with contextlib.suppress(OSError):
                real_close(fd)


def test_round89_cancelled_return_retry_and_retry_interrupt_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R89 PRRT_kwDOWLcHvc7EOiM4 & PRRT_kwDOWLcHvc7EOiM6:
    1. When _thaw_record_best_effort() catches a KeyboardInterrupt during cleanup (e.g. closing
       PID A's pidfd), appends it to cancel_out, and returns False before reaching PID B (with
       pre-release save absent on full disk), _rollback_unguarded_pre_release() retries ONLY
       outstanding PID B without re-signaling PID A before propagating KeyboardInterrupt.
    2. When a second KeyboardInterrupt escapes inside either the outstanding-PID retry or the
       full-record retry, _rollback_unguarded_pre_release() captures it and keeps release_entered
       so _rollback_freeze() still writes the recovery phone.json (thaw_recovery_needed=True)
       before propagating the original KeyboardInterrupt."""
    import errno as errno_mod
    import signal as signal_mod

    import simbox.turbo.pool as turbo_pool

    real_close = os.close
    real_atomic = turbo_pool.atomic_write_json
    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)

    # --- 1. PRRT_kwDOWLcHvc7EOiM4: Cancelled False return retries ONLY outstanding PID B ---
    c_paths = SimboxPaths(home=tmp_path / "cancelled-return-retry")
    c_fds: dict[int, int] = {}
    c_live: set[int] = set()
    c_cont_fds: set[int] = set()
    c_sigs: list[tuple[int, int]] = []
    c_ki_fired = [False]

    def _c_open(pid: int, *_a: Any, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        c_fds[fd] = pid
        c_live.add(fd)
        return fd

    def _c_send(fd: int, sig: int, *_a: Any) -> None:
        c_sigs.append((c_fds[fd], int(sig)))
        if sig == signal_mod.SIGCONT:
            c_cont_fds.add(fd)

    def _c_close(fd: int) -> None:
        c_live.discard(fd)
        real_close(fd)
        if fd in c_cont_fds and not c_ki_fired[0]:
            c_ki_fired[0] = True
            raise KeyboardInterrupt("cancelled closing PID A pidfd")

    c_client = NativeTurboClient(paths=c_paths, list_devices_fn=lambda: [])
    try:
        with monkeypatch.context() as mp:
            mp.setattr(
                turbo_pool,
                "_discover_device_pids",
                lambda *_a, **_kw: [(98501, 993), (98502, 994)],
            )
            mp.setattr(turbo_pool, "_open_verified_pidfd", _c_open)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _c_send, raising=False)
            mp.setattr(
                turbo_pool,
                "_write_thaw_intent",
                lambda *_a, **_kw: (_ for _ in ()).throw(IphoneBridgeError("guard unwritable")),
            )
            mp.setattr(
                turbo_pool,
                "atomic_write_json",
                lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno_mod.ENOSPC, "disk full")),
            )
            mp.setattr(c_client, "ps", lambda *_a, **_kw: {})
            mp.setattr(os, "close", _c_close)
            with pytest.raises(KeyboardInterrupt, match="closing PID A pidfd"):
                c_client.freeze_device("phone", exclusive_cgroup=False)
        assert c_ki_fired[0] is True
        assert c_live == set()
        cont_pids = [pid for pid, sig in c_sigs if sig == int(signal_mod.SIGCONT)]
        # PID A resumed once before KI; outstanding retry resumed PID B once (A NOT repeated!).
        assert cont_pids == [98501, 98502]
        assert not (c_paths.native_freeze_dir / "phone.json").exists()
    finally:
        for fd in list(c_live):
            c_live.discard(fd)
            with contextlib.suppress(OSError):
                real_close(fd)

    # --- 2. PRRT_kwDOWLcHvc7EOiM6: Second KI inside retry still reaches recovery record write ---
    for mode in ("outstanding_retry", "full_retry"):
        r_paths = SimboxPaths(home=tmp_path / f"retry-ki-{mode}")
        r_fds: dict[int, int] = {}
        r_live: set[int] = set()
        r_sigs: list[tuple[int, int]] = []
        r_writes = [0]
        r_thaw_calls = [0]

        def _r_open(
            pid: int,
            *_a: Any,
            _fds: dict[int, int] = r_fds,
            _live: set[int] = r_live,
            **_kw: Any,
        ) -> int:
            fd = os.open(os.devnull, os.O_RDONLY)
            _fds[fd] = pid
            _live.add(fd)
            return fd

        def _r_send(
            fd: int,
            sig: int,
            *_a: Any,
            _fds: dict[int, int] = r_fds,
            _sigs: list[tuple[int, int]] = r_sigs,
        ) -> None:
            _sigs.append((_fds[fd], int(sig)))

        def _r_close(fd: int, *, _live: set[int] = r_live) -> None:
            _live.discard(fd)
            real_close(fd)

        def _r_write(
            path: Path,
            payload: Any,
            *,
            _writes: list[int] = r_writes,
        ) -> None:
            _writes[0] += 1
            # Fail initial save (#1) and pre-release save (#2); succeed on final recovery save (#3).
            if _writes[0] <= 2:
                raise OSError(errno_mod.EIO, f"transient write failure #{_writes[0]}")
            real_atomic(path, payload)

        r_client = NativeTurboClient(paths=r_paths, list_devices_fn=lambda: [])
        real_r_best = r_client._thaw_record_best_effort

        def _r_best_effort(
            rec: Any,
            *a: Any,
            _calls: list[int] = r_thaw_calls,
            _mode: str = mode,
            _real: Any = real_r_best,
            **kw: Any,
        ) -> bool:
            _calls[0] += 1
            if _calls[0] == 1:
                if _mode == "outstanding_retry":
                    from dataclasses import replace as dc_replace

                    # Resume PID A, populate cancel_out, and return False (triggers outstanding).
                    partial_rec = dc_replace(rec, pids=rec.pids[:1])
                    _real(partial_rec, *a, **kw)
                    cancel_list = kw.get("cancel_out")
                    if isinstance(cancel_list, list):
                        cancel_list.append(KeyboardInterrupt("first KI on cancelled return"))
                    return False
                raise KeyboardInterrupt("first KI before any PID resumed")
            # Second call is the retry inside _rollback_unguarded_pre_release -> raise second KI!
            raise KeyboardInterrupt(f"second KI inside {_mode}")

        try:
            with monkeypatch.context() as mp:
                mp.setattr(
                    turbo_pool,
                    "_discover_device_pids",
                    lambda *_a, **_kw: [(98601, 995), (98602, 996)],
                )
                mp.setattr(turbo_pool, "_open_verified_pidfd", _r_open)
                mp.setattr(turbo_pool.signal, "pidfd_send_signal", _r_send, raising=False)
                mp.setattr(turbo_pool, "atomic_write_json", _r_write)
                mp.setattr(
                    turbo_pool,
                    "_write_thaw_intent",
                    lambda *_a, **_kw: (_ for _ in ()).throw(IphoneBridgeError("guard unwritable")),
                )
                mp.setattr(r_client, "_thaw_record_best_effort", _r_best_effort)
                mp.setattr(r_client, "ps", lambda *_a, **_kw: {})
                mp.setattr(os, "close", _r_close)
                with pytest.raises(KeyboardInterrupt, match="first KI"):
                    r_client.freeze_device("phone", exclusive_cgroup=False)
            assert r_live == set()
            assert r_thaw_calls[0] == 2
            # Recovery write (#3) MUST have run with thaw_recovery_needed=True so PID(s) are not
            # stranded without a record!
            assert r_writes[0] == 3
            r_state = r_paths.native_freeze_dir / "phone.json"
            assert r_state.exists()
            doc = json.loads(r_state.read_text(encoding="utf-8"))
            assert doc.get("thaw_recovery_needed") is True
            assert [p["pid"] for p in doc["pids"]] == [98601, 98602]
        finally:
            for fd in list(r_live):
                r_live.discard(fd)
                with contextlib.suppress(OSError):
                    real_close(fd)

    # --- 3. Earlier pre-save cancel followed by non-cancelled thaw EPERM does NOT retry thaw ---
    p_paths = SimboxPaths(home=tmp_path / "no-redundant-retry")
    p_fds: dict[int, int] = {}
    p_live: set[int] = set()
    p_writes = [0]
    p_thaw_calls = [0]

    def _p_open(pid: int, *_a: Any, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        p_fds[fd] = pid
        p_live.add(fd)
        return fd

    def _p_send(fd: int, sig: int, *_a: Any) -> None:
        if sig == signal_mod.SIGCONT:
            raise OSError(errno_mod.EPERM, "non-cancelled SIGCONT EPERM")

    def _p_close(fd: int) -> None:
        p_live.discard(fd)
        real_close(fd)

    def _p_write(path: Path, payload: Any) -> None:
        p_writes[0] += 1
        if p_writes[0] == 1:
            raise OSError(errno_mod.EIO, "initial save failed")
        if p_writes[0] == 2:
            raise KeyboardInterrupt("pre-save attempt 1 KI")
        if p_writes[0] == 3:
            raise OSError(errno_mod.ENOSPC, "pre-save attempt 2 full")
        real_atomic(path, payload)

    p_client = NativeTurboClient(paths=p_paths, list_devices_fn=lambda: [])
    real_p_best = p_client._thaw_record_best_effort

    def _p_best(rec: Any, *a: Any, **kw: Any) -> bool:
        p_thaw_calls[0] += 1
        return bool(real_p_best(rec, *a, **kw))

    try:
        with monkeypatch.context() as mp:
            mp.setattr(
                turbo_pool,
                "_discover_device_pids",
                lambda *_a, **_kw: [(98701, 997), (98702, 998)],
            )
            mp.setattr(turbo_pool, "_open_verified_pidfd", _p_open)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _p_send, raising=False)
            mp.setattr(turbo_pool, "atomic_write_json", _p_write)
            mp.setattr(
                turbo_pool,
                "_write_thaw_intent",
                lambda *_a, **_kw: (_ for _ in ()).throw(IphoneBridgeError("guard unwritable")),
            )
            mp.setattr(p_client, "_thaw_record_best_effort", _p_best)
            mp.setattr(p_client, "ps", lambda *_a, **_kw: {})
            mp.setattr(os, "close", _p_close)
            with pytest.raises(KeyboardInterrupt, match="pre-save attempt 1 KI"):
                p_client.freeze_device("phone", exclusive_cgroup=False)
        assert p_live == set()
        assert p_thaw_calls[0] == 1
        assert (p_paths.native_freeze_dir / "phone.json").exists()
    finally:
        for fd in list(p_live):
            p_live.discard(fd)
            with contextlib.suppress(OSError):
                real_close(fd)


@pytest.mark.parametrize(
    "case",
    [
        "agreed",
        "folder",
        "legacy",
        "disagree",
        "duplicate",
        "invalid",
        "missing",
        "symlink",
        "fifo",
    ],
)
def test_freeze_uses_only_consistent_native_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    from simbox.native import resolve_x86sim_device_uuid

    paths = SimboxPaths(tmp_path / "box")
    a = "11111111-aaaa-4bbb-8ccc-111111111111"
    b = "22222222-aaaa-4bbb-8ccc-222222222222"
    directory = tmp_path / "device-a64-phone"
    directory.mkdir()
    env = f"SIMULATOR_UDID={b if case == 'disagree' else a}\n"
    if case in {"duplicate", "invalid"}:
        env += f"SIMULATOR_UDID={b if case == 'duplicate' else 'bogus'}\n"
    marker = directory / "sim.env"
    (directory / "data").mkdir()
    if case == "symlink":
        (tmp_path / "other").write_text(env, encoding="utf-8")
        marker.symlink_to(tmp_path / "other")
    elif case == "fifo":
        os.mkfifo(marker)
    elif case != "missing":
        marker.write_text(env, encoding="utf-8")
    row = {"name": "phone", "id": directory.name if case == "folder" else a}
    if case != "legacy":
        row["path"] = str(directory)
    expected = a if case in {"agreed", "folder", "legacy", "missing"} else None
    assert resolve_x86sim_device_uuid(row) == expected
    client = NativeTurboClient(paths=paths, list_devices_fn=lambda: [row])
    monkeypatch.setattr(client, "ps", lambda *_a, **_kw: {"processes": [{"linux_pid": 42424}]})
    monkeypatch.setattr(
        "simbox.turbo.pool._discover_device_pids", lambda *_a, **_kw: [(42424, 98765)]
    )
    monkeypatch.setattr(
        "simbox.turbo.pool._find_dedicated_cgroup_freeze_file", lambda *_a, **_kw: tmp_path / "cg"
    )
    events: list[str] = []

    def record_write(path: Path, value: str, **kwargs: Any) -> tuple[int, int]:
        events.append(value)
        return 41, 52

    monkeypatch.setattr("simbox.turbo.pool._write_cgroup_freeze_value", record_write)
    assert client.freeze_device("phone", exclusive_cgroup=True).device_uuid == expected
    assert events == ["1"]
    assert (
        json.loads((paths.native_freeze_dir / "phone.json").read_bytes()).get("device_uuid")
        == expected
    )


@pytest.mark.parametrize("case", ["duplicate", "conflict", "unrelated", "same"])
def test_freeze_binding_requires_a_unique_uuid_across_inventory(case: str) -> None:
    from simbox.turbo.pool import _match_unique_inventory_uuid

    uid = "11111111-aaaa-4bbb-8ccc-111111111111"
    other = "22222222-aaaa-4bbb-8ccc-222222222222"
    devices = [{"name": "phone", "id": uid}, {"name": "tablet", "id": other}]
    if case == "duplicate":
        devices[1]["id"] = uid.upper()
    elif case == "conflict":
        devices[1]["device_uuid"] = uid
    elif case == "unrelated":
        devices.append({"name": "other", "id": other})
    assert _match_unique_inventory_uuid(devices, "phone") == (
        uid if case in {"unrelated", "same"} else None
    )


@pytest.mark.parametrize("fault", ["status", "stat", "fdinfo", "malformed", "gone", "reused"])
def test_thaw_keeps_record_on_indeterminate_process_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    import errno
    from unittest.mock import Mock

    from simbox.turbo.freeze import FrozenDeviceRecord

    paths = SimboxPaths(home=tmp_path / "box")
    paths.native_freeze_dir.mkdir(parents=True)
    record = FrozenDeviceRecord(
        device="phone", method="sigstop", frozen_at="2026-12-14T00:00:00Z", pids=((42424, 123),)
    )
    path = paths.native_freeze_dir / "phone.json"
    path.write_text(json.dumps(record.to_dict()), encoding="utf-8")
    before = path.read_bytes()
    root = tmp_path / "proc"
    process = root / "42424"
    process.mkdir(parents=True)
    (process / "status").write_text(f"Uid:\t{os.geteuid()}\n", encoding="ascii")
    ticks = 2 if fault == "reused" else 123
    (process / "stat").write_text("42424 (test) T " + "0 " * 18 + str(ticks), encoding="ascii")
    info = root / "self" / "fdinfo"
    info.mkdir(parents=True)
    original = os.open

    def pidfd(pid: int, flags: int) -> int:
        if fault == "gone":
            raise ProcessLookupError
        fd = original(os.devnull, os.O_RDONLY)
        (info / str(fd)).write_text(
            "?" if fault == "malformed" else f"Pid:\t{pid}\n", encoding="ascii"
        )
        return fd

    def fail_open(file: Any, *args: Any, **kwargs: Any) -> int:
        if isinstance(file, Path) and (file.name == fault or file.parent.name == fault):
            raise OSError(errno.EMFILE, "cannot read identity")
        return original(file, *args, **kwargs)

    send = Mock()
    monkeypatch.setattr(os, "pidfd_open", pidfd, raising=False)
    monkeypatch.setattr(signal, "pidfd_send_signal", send, raising=False)
    monkeypatch.setattr(os, "open", fail_open)
    client = NativeTurboClient(paths=paths)
    if fault in {"gone", "reused"}:
        client.thaw_device("phone", proc_root=root)
        assert not path.exists()
    else:
        with pytest.raises(IphoneBridgeError):
            client.thaw_device("phone", proc_root=root)
        assert path.read_bytes() == before
    send.assert_not_called()


@pytest.mark.parametrize("case", ["stable", "invalid", "replaced", "missing", "duplicate", "io"])
def test_reserved_freeze_rechecks_identity_after_cgroup_discovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    from simbox.turbo import pool

    paths = SimboxPaths(home=tmp_path / "box")
    uid = "aaaaaaaa-1111-2222-3333-444444444444"
    rows = [{"name": "phone", "id": uid}]
    writes: list[str] = []
    discovered = False

    def inventory() -> list[dict[str, str]]:
        if discovered and case == "io":
            raise OSError("inventory unavailable")
        return rows

    def discover(*args: object, **kwargs: object) -> Path:
        nonlocal discovered
        discovered = True
        if case == "replaced":
            rows[0]["id"] = "bbbbbbbb-1111-2222-3333-444444444444"
        elif case == "duplicate":
            rows.append({"name": "other", "id": uid})
        elif case == "missing":
            rows.clear()
        return tmp_path / "cg" / "cgroup.freeze"

    client = NativeTurboClient(paths=paths, list_devices_fn=inventory)
    monkeypatch.setattr(client, "ps", lambda *a, **kw: {})
    monkeypatch.setattr(pool, "_discover_device_pids", lambda *a, **kw: [(4242, 17)])
    monkeypatch.setattr(pool, "_find_dedicated_cgroup_freeze_file", discover)
    monkeypatch.setattr(pool, "pid_uuid_binding", lambda *args, **kwargs: "match")
    monkeypatch.setattr(pool, "verify_cgroup_frozen_membership", lambda *args, **kwargs: None)
    monkeypatch.setattr(pool, "process_has_exited", lambda *args: False)
    monkeypatch.setattr(
        pool, "read_proc_uid_state_and_starttime", lambda *args, **kwargs: (os.geteuid(), "S", 17)
    )
    monkeypatch.setattr(
        pool, "_write_cgroup_freeze_value", lambda path, value, **kw: writes.append(value) or (1, 2)
    )
    if case == "stable":
        record = client.freeze_device("phone", expected_uuid=uid.upper(), exclusive_cgroup=True)
        assert record.device_uuid == uid and writes == ["1"]
    else:
        with pytest.raises(HostCheckError if case == "invalid" else IphoneBridgeError):
            client.freeze_device(
                "phone", expected_uuid="bad" if case == "invalid" else uid, exclusive_cgroup=True
            )
        assert discovered == (case != "invalid")
        assert not writes
        assert not (paths.native_freeze_dir / "phone.json").exists()


@pytest.mark.parametrize("rollback", ["resumed", "gone", "failed", "first"])
def test_partial_freeze_preserves_only_unconfirmed_resumes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rollback: str
) -> None:
    import errno

    from simbox.turbo import pool

    paths = SimboxPaths(home=tmp_path / "box")
    client = NativeTurboClient(paths=paths, list_devices_fn=lambda: [])
    monkeypatch.setattr(client, "ps", lambda *a, **kw: {})
    pids = [(4242, 17), (4243, 18), (4244, 19)]
    monkeypatch.setattr(pool, "_discover_device_pids", lambda *a, **kw: pids)
    signals: list[tuple[int, int]] = []
    handles: dict[int, int] = {}

    def verify(pid: int, *args: object, **kwargs: object) -> int:
        if pid == 4244 or rollback == "first":
            raise OSError(errno.EMFILE, "unavailable")
        fd = os.open(os.devnull, os.O_RDONLY)
        handles[fd] = pid
        return fd

    def send(fd: int, sig: int) -> None:
        signals.append((handles[fd], sig))
        if sig == signal.SIGCONT and handles[fd] == 4242:
            if rollback == "failed":
                raise OSError(errno.EIO, "unconfirmed")
            if rollback == "gone":
                raise ProcessLookupError

    monkeypatch.setattr(pool, "_open_verified_pidfd", verify)
    monkeypatch.setattr(signal, "pidfd_send_signal", send, raising=False)
    with pytest.raises(IphoneBridgeError):
        client.freeze_device("phone", exclusive_cgroup=False)
    assert signals == (
        []
        if rollback == "first"
        else [(pid, sig) for sig in (signal.SIGSTOP, signal.SIGCONT) for pid in (4242, 4243)]
    )
    records = client.list_frozen_devices(strict=True)
    if rollback == "failed":
        assert len(records) == 1 and records[0].pids == ((4242, 17),)
        assert records[0].device_uuid is None
    else:
        assert not records


@pytest.mark.usefixtures("python_sigint_handler")
def test_round90_sigint_defer_retry_selection_and_exited_pid_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R90 #8, #9, #10 + F90-2 & F90-3:
    1. Live SIGINT handler firing during SIGCONT delivery is deferred until PID A is recorded
       in resumed_out so retry signals ONLY PID B (never [A, A, B]).
    2. Second KeyboardInterrupt during retry selection (constructing the outstanding subset)
       still reaches recovery write #3 with thaw_recovery_needed=True and propagates the first KI.
    3. Second KeyboardInterrupt after retry has released every original PID writes NO recovery
       record and propagates the first KI.
    4. Confirmed-exited PID (_open_verified_pidfd -> None) completes rollback cleanly without
       leaving phone.json, whereas OSError(EIO) still retains phone.json."""
    import errno as errno_mod
    import signal as signal_mod

    from simbox.turbo import pool as turbo_pool

    real_close = os.close
    real_atomic = turbo_pool.atomic_write_json

    # --- 1. PRRT_kwDOWLcHvc7EPNzo / F90-3: Live SIGINT handler during SIGCONT delivery ---
    h_paths = SimboxPaths(home=tmp_path / "sigint-during-sigcont")
    h_fds: dict[int, int] = {}
    h_live: set[int] = set()
    h_sigs: list[tuple[int, int]] = []
    h_fired = [False]

    def _h_open(pid: int, *_a: Any, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        h_fds[fd] = pid
        h_live.add(fd)
        return fd

    def _h_send(fd: int, sig: int, *_a: Any) -> None:
        pid = h_fds[fd]
        h_sigs.append((pid, int(sig)))
        if sig == signal_mod.SIGCONT and pid == 98801 and not h_fired[0]:
            h_fired[0] = True
            handler = signal_mod.getsignal(signal_mod.SIGINT)
            assert callable(handler)
            handler(signal_mod.SIGINT, None)

    def _h_close(fd: int) -> None:
        h_live.discard(fd)
        real_close(fd)

    h_client = NativeTurboClient(paths=h_paths, list_devices_fn=lambda: [])
    try:
        with monkeypatch.context() as mp:
            mp.setattr(
                turbo_pool,
                "_discover_device_pids",
                lambda *_a, **_kw: [(98801, 1001), (98802, 1002)],
            )
            mp.setattr(turbo_pool, "_open_verified_pidfd", _h_open)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _h_send, raising=False)
            mp.setattr(
                turbo_pool,
                "_write_thaw_intent",
                lambda *_a, **_kw: (_ for _ in ()).throw(IphoneBridgeError("guard unwritable")),
            )
            mp.setattr(
                turbo_pool,
                "atomic_write_json",
                lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno_mod.ENOSPC, "disk full")),
            )
            mp.setattr(h_client, "ps", lambda *_a, **_kw: {})
            mp.setattr(os, "close", _h_close)
            with pytest.raises(KeyboardInterrupt):
                h_client.freeze_device("phone", exclusive_cgroup=False)
        assert h_fired[0] is True
        assert h_live == set()
        assert [pid for pid, sig in h_sigs if sig == int(signal_mod.SIGCONT)] == [98801, 98802]
        assert not (h_paths.native_freeze_dir / "phone.json").exists()
    finally:
        for fd in list(h_live):
            h_live.discard(fd)
            with contextlib.suppress(OSError):
                real_close(fd)

    # --- 2. F90-2: Second KI during retry selection still reaches recovery write #3 ---
    s_paths = SimboxPaths(home=tmp_path / "retry-selection-ki")
    s_fds: dict[int, int] = {}
    s_live: set[int] = set()
    s_writes = [0]
    s_replace_calls = [0]
    real_replace = turbo_pool.replace

    def _s_open(pid: int, *_a: Any, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        s_fds[fd] = pid
        s_live.add(fd)
        return fd

    def _s_send(fd: int, sig: int, *_a: Any) -> None:
        del fd, sig

    def _s_close(fd: int) -> None:
        s_live.discard(fd)
        real_close(fd)

    def _s_write(path: Path, payload: Any) -> None:
        s_writes[0] += 1
        if s_writes[0] <= 2:
            raise OSError(errno_mod.EIO, f"transient write failure #{s_writes[0]}")
        real_atomic(path, payload)

    def _s_replace(obj: Any, /, **changes: Any) -> Any:
        if "pids" in changes and s_replace_calls[0] == 0:
            s_replace_calls[0] += 1
            raise KeyboardInterrupt("second KI during retry selection")
        return real_replace(obj, **changes)

    s_client = NativeTurboClient(paths=s_paths, list_devices_fn=lambda: [])
    real_s_best = s_client._thaw_record_best_effort

    def _s_best(rec: Any, *a: Any, **kw: Any) -> bool:
        partial_rec = real_replace(rec, pids=rec.pids[:1])
        real_s_best(partial_rec, *a, **kw)
        cancel_list = kw.get("cancel_out")
        if isinstance(cancel_list, list):
            cancel_list.append(KeyboardInterrupt("first KI on close"))
        return False

    try:
        with monkeypatch.context() as mp:
            mp.setattr(
                turbo_pool,
                "_discover_device_pids",
                lambda *_a, **_kw: [(98811, 1003), (98812, 1004)],
            )
            mp.setattr(turbo_pool, "_open_verified_pidfd", _s_open)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _s_send, raising=False)
            mp.setattr(turbo_pool, "atomic_write_json", _s_write)
            mp.setattr(turbo_pool, "replace", _s_replace)
            mp.setattr(
                turbo_pool,
                "_write_thaw_intent",
                lambda *_a, **_kw: (_ for _ in ()).throw(IphoneBridgeError("guard unwritable")),
            )
            mp.setattr(s_client, "_thaw_record_best_effort", _s_best)
            mp.setattr(s_client, "ps", lambda *_a, **_kw: {})
            mp.setattr(os, "close", _s_close)
            with pytest.raises(KeyboardInterrupt, match="first KI on close"):
                s_client.freeze_device("phone", exclusive_cgroup=False)
        assert s_live == set()
        assert s_replace_calls[0] == 1
        assert s_writes[0] == 3
        s_state = s_paths.native_freeze_dir / "phone.json"
        assert s_state.exists()
        s_doc = json.loads(s_state.read_text(encoding="utf-8"))
        assert s_doc.get("thaw_recovery_needed") is True
    finally:
        for fd in list(s_live):
            s_live.discard(fd)
            with contextlib.suppress(OSError):
                real_close(fd)

    # --- 3. PRRT_kwDOWLcHvc7EPNzu: Interrupted retry that released all PIDs writes NO record ---
    c_paths = SimboxPaths(home=tmp_path / "retry-complete-ki")
    c_fds: dict[int, int] = {}
    c_live: set[int] = set()
    c_writes = [0]
    c_calls = [0]

    def _c_open(pid: int, *_a: Any, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        c_fds[fd] = pid
        c_live.add(fd)
        return fd

    def _c_send(fd: int, sig: int, *_a: Any) -> None:
        del fd, sig

    def _c_close(fd: int) -> None:
        c_live.discard(fd)
        real_close(fd)

    def _c_write(path: Path, payload: Any) -> None:
        c_writes[0] += 1
        if c_writes[0] <= 2:
            raise OSError(errno_mod.EIO, f"transient write failure #{c_writes[0]}")
        real_atomic(path, payload)

    c_client = NativeTurboClient(paths=c_paths, list_devices_fn=lambda: [])
    real_c_best = c_client._thaw_record_best_effort

    def _c_best(rec: Any, *a: Any, **kw: Any) -> bool:
        c_calls[0] += 1
        if c_calls[0] == 1:
            partial_rec = real_replace(rec, pids=rec.pids[:1])
            real_c_best(partial_rec, *a, **kw)
            cancel_list = kw.get("cancel_out")
            if isinstance(cancel_list, list):
                cancel_list.append(KeyboardInterrupt("first KI after PID A"))
            return False
        real_c_best(rec, *a, **kw)
        raise KeyboardInterrupt("second KI after retry released PID B")

    try:
        with monkeypatch.context() as mp:
            mp.setattr(
                turbo_pool,
                "_discover_device_pids",
                lambda *_a, **_kw: [(98821, 1005), (98822, 1006)],
            )
            mp.setattr(turbo_pool, "_open_verified_pidfd", _c_open)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _c_send, raising=False)
            mp.setattr(turbo_pool, "atomic_write_json", _c_write)
            mp.setattr(
                turbo_pool,
                "_write_thaw_intent",
                lambda *_a, **_kw: (_ for _ in ()).throw(IphoneBridgeError("guard unwritable")),
            )
            mp.setattr(c_client, "_thaw_record_best_effort", _c_best)
            mp.setattr(c_client, "ps", lambda *_a, **_kw: {})
            mp.setattr(os, "close", _c_close)
            with pytest.raises(KeyboardInterrupt, match="first KI after PID A"):
                c_client.freeze_device("phone", exclusive_cgroup=False)
        assert c_live == set()
        assert c_calls[0] == 2
        assert c_writes[0] == 2
        assert not (c_paths.native_freeze_dir / "phone.json").exists()
    finally:
        for fd in list(c_live):
            c_live.discard(fd)
            with contextlib.suppress(OSError):
                real_close(fd)

    # --- 4. PRRT_kwDOWLcHvc7EPNzz: Confirmed-exited PID (None) vs unreadable procfs (EIO) ---
    for probe_mode in ("exited_none", "eio_error"):
        e_paths = SimboxPaths(home=tmp_path / f"exited-pid-{probe_mode}")
        e_fds: dict[int, int] = {}
        e_live: set[int] = set()
        e_open_counts: dict[int, int] = {}

        def _e_open(
            pid: int,
            *_a: Any,
            _mode: str = probe_mode,
            _fds: dict[int, int] = e_fds,
            _live: set[int] = e_live,
            _counts: dict[int, int] = e_open_counts,
            **_kw: Any,
        ) -> int | None:
            _counts[pid] = _counts.get(pid, 0) + 1
            # First open is during freeze SIGSTOP; second open is during rollback SIGCONT.
            if pid == 98832 and _counts[pid] >= 2:
                if _mode == "exited_none":
                    return None
                raise OSError(errno_mod.EIO, "procfs unreadable")
            fd = os.open(os.devnull, os.O_RDONLY)
            _fds[fd] = pid
            _live.add(fd)
            return fd

        def _e_send(fd: int, sig: int, *_a: Any) -> None:
            del fd, sig

        def _e_close(fd: int, *, _live: set[int] = e_live) -> None:
            _live.discard(fd)
            real_close(fd)

        e_writes = [0]

        def _e_write(path: Path, payload: Any, *, _w: list[int] = e_writes) -> None:
            _w[0] += 1
            if _w[0] == 1:
                raise OSError(errno_mod.EIO, "initial metadata save failed")
            real_atomic(path, payload)

        e_client = NativeTurboClient(paths=e_paths, list_devices_fn=lambda: [])
        try:
            with monkeypatch.context() as mp:
                mp.setattr(
                    turbo_pool,
                    "_discover_device_pids",
                    lambda *_a, **_kw: [(98831, 1007), (98832, 1008)],
                )
                mp.setattr(turbo_pool, "_open_verified_pidfd", _e_open)
                mp.setattr(turbo_pool.signal, "pidfd_send_signal", _e_send, raising=False)
                mp.setattr(turbo_pool, "atomic_write_json", _e_write)
                mp.setattr(e_client, "ps", lambda *_a, **_kw: {})
                mp.setattr(os, "close", _e_close)
                with pytest.raises(IphoneBridgeError):
                    e_client.freeze_device("phone", exclusive_cgroup=False)
            assert e_live == set()
            state_file = e_paths.native_freeze_dir / "phone.json"
            if probe_mode == "exited_none":
                assert not state_file.exists()
            else:
                assert state_file.exists()
                e_doc = json.loads(state_file.read_text(encoding="utf-8"))
                assert [p["pid"] for p in e_doc["pids"]] == [98831, 98832]
        finally:
            for fd in list(e_live):
                e_live.discard(fd)
                with contextlib.suppress(OSError):
                    real_close(fd)

    # --- 5. Guarded-path SIGINT during SIGCONT on the final PID still unlinks phone.json ---
    g_paths = SimboxPaths(home=tmp_path / "guarded-last-pid-sigint")
    g_fds: dict[int, int] = {}
    g_live: set[int] = set()
    g_sigs: list[tuple[int, int]] = []
    g_fired = [False]
    g_writes = [0]

    def _g_open(pid: int, *_a: Any, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        g_fds[fd] = pid
        g_live.add(fd)
        return fd

    def _g_send(fd: int, sig: int, *_a: Any) -> None:
        pid = g_fds[fd]
        g_sigs.append((pid, int(sig)))
        if sig == signal_mod.SIGCONT and pid == 98842 and not g_fired[0]:
            g_fired[0] = True
            handler = signal_mod.getsignal(signal_mod.SIGINT)
            assert callable(handler)
            handler(signal_mod.SIGINT, None)

    def _g_close(fd: int) -> None:
        g_live.discard(fd)
        real_close(fd)

    def _g_write(path: Path, payload: Any) -> None:
        g_writes[0] += 1
        if g_writes[0] == 1:
            raise OSError(errno_mod.EIO, "initial metadata save failed")
        real_atomic(path, payload)

    g_client = NativeTurboClient(paths=g_paths, list_devices_fn=lambda: [])
    try:
        with monkeypatch.context() as mp:
            mp.setattr(
                turbo_pool,
                "_discover_device_pids",
                lambda *_a, **_kw: [(98841, 1009), (98842, 1010)],
            )
            mp.setattr(turbo_pool, "_open_verified_pidfd", _g_open)
            mp.setattr(turbo_pool.signal, "pidfd_send_signal", _g_send, raising=False)
            mp.setattr(turbo_pool, "atomic_write_json", _g_write)
            mp.setattr(g_client, "ps", lambda *_a, **_kw: {})
            mp.setattr(os, "close", _g_close)
            with pytest.raises(KeyboardInterrupt):
                g_client.freeze_device("phone", exclusive_cgroup=False)
        assert g_fired[0] is True
        assert g_live == set()
        assert [pid for pid, sig in g_sigs if sig == int(signal_mod.SIGCONT)] == [98841, 98842]
        assert not (g_paths.native_freeze_dir / "phone.json").exists()
    finally:
        for fd in list(g_live):
            g_live.discard(fd)
            with contextlib.suppress(OSError):
                real_close(fd)


def test_x86sim_appimage_fuse_excluded_and_launchd_name_uuid_matched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AppImage FUSE mount servers are never matched as simulator workload PIDs, while
    XPC_SIMULATOR_LAUNCHD_NAME embedded UUIDs verify binding and unrelated env UUIDs are ignored."""
    from simbox.turbo.freeze import (
        FreezeIdentityMismatchError,
        _discover_device_pids,
        _is_x86sim_runtime_executable,
        _pid_uuid_binding,
    )

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    unrelated_uuid = "33333333-aaaa-4bbb-8ccc-333333333333"
    assert (
        _is_x86sim_runtime_executable(
            "/home/user/.local/share/simbox/engine/x86sim/releases/0.12.6/x86sim.AppImage",
            "/home/user/.local/share/simbox/engine/x86sim/releases/0.12.6/x86sim.AppImage",
        )
        is False
    )
    assert (
        _is_x86sim_runtime_executable(
            "/usr/local/bin/x86sim",
            "/home/u/.local/share/simbox/engine/x86sim/0.12.6/x86sim.AppImage (deleted)",
        )
        is False
    )
    assert (
        _is_x86sim_runtime_executable(
            "/home/user/.local/share/x86sim/app/0.12.6/tools/launcher/target/release/x86sim",
            "",
        )
        is True
    )

    fake_proc = tmp_path / "proc"
    my_uid = os.geteuid()
    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)

    def _mk_proc(
        pid: int,
        *,
        start: int,
        cmdline: bytes,
        env: bytes = b"",
        cgroup: str | None = None,
    ) -> None:
        pdir = fake_proc / str(pid)
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "status").write_text(
            f"Name:\tx86sim\nUid:\t{my_uid}\t{my_uid}\t{my_uid}\t{my_uid}\n",
            encoding="utf-8",
        )
        (pdir / "stat").write_text(
            f"{pid} (x86sim) S " + " ".join(["0"] * 18) + f" {start} 0 0\n",
            encoding="utf-8",
        )
        (pdir / "cmdline").write_bytes(cmdline)
        (pdir / "environ").write_bytes(env)
        if cgroup is not None:
            (pdir / "cgroup").write_text(f"0::{cgroup}\n", encoding="utf-8")

    # AppImage squashfuse server sits in caller's cgroup with no UUID — must be excluded,
    # including when explicitly passed in ps_pids even if placed in the dedicated scope.
    _mk_proc(
        70001,
        start=100,
        cmdline=(
            b"/home/u/.local/share/simbox/engine/x86sim/releases/0.12.6/x86sim.AppImage\x00"
            b"x86sim\x00start\x00/home/u/.local/share/x86sim/var/device-a64-iphone18\x00"
        ),
        env=f"T3CODE_THREAD_ID={unrelated_uuid}\x00".encode(),
        cgroup="/user.slice/user-1000.slice/user@1000.service/x86sim.slice/x86sim-70000.scope",
    )
    # Real iOS daemon carrying XPC_SIMULATOR_LAUNCHD_NAME + unrelated LaunchInstanceID.
    _mk_proc(
        70002,
        start=200,
        cmdline=b"/opt/x86sim/RuntimeRoot/System/Library/CoreServices/SpringBoard\x00",
        env=(
            f"XPC_SIMULATOR_LAUNCHD_NAME=com.apple.CoreSimulator.SimDevice.{udid_a.upper()}\x00"
            f"LaunchInstanceID={unrelated_uuid}\x00"
        ).encode(),
        cgroup="/user.slice/user-1000.slice/user@1000.service/x86sim.slice/x86sim-70000.scope",
    )
    assert (
        _pid_uuid_binding(
            70002,
            ["/opt/x86sim/RuntimeRoot/System/Library/CoreServices/SpringBoard"],
            expected_uuid=udid_a,
            starttime=200,
            proc_root=fake_proc,
        )
        == "match"
    )
    assert (
        _pid_uuid_binding(
            70002,
            ["/opt/x86sim/RuntimeRoot/System/Library/CoreServices/SpringBoard"],
            expected_uuid=udid_b,
            starttime=200,
            proc_root=fake_proc,
        )
        == "mismatch"
    )
    assert _discover_device_pids(
        "iphone18",
        ps_pids=[70001, 70002],
        proc_root=fake_proc,
        expected_uuid=udid_a,
        ps_uuid_bound_pids={70001: 100},
    ) == [(70002, 200)]

    # Conflicting UUID in XPC_SIMULATOR_LAUNCHD_NAME still fails closed.
    with pytest.raises(FreezeIdentityMismatchError, match="70002"):
        _discover_device_pids(
            "iphone18",
            ps_pids=[70002],
            proc_root=fake_proc,
            expected_uuid=udid_b,
        )


@pytest.mark.parametrize(
    "case",
    [
        "same_scope",
        "unnamed_helper_in_scope",
        "shared_cgroup",
        "slice_only",
        "other_scope",
        "poisoned_uuid",
        "poisoned_uid",
        "unreadable_cgroup_live",
        "unreadable_environ_live",
        "matched_exited_before_scan",
    ],
)
def test_x86sim_dedicated_instance_scope_uuid_binding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """UUID-pinned freeze accepts helper daemons (device-path and unnamed runtime helpers) in the
    same dedicated x86sim.slice/x86sim-<pid>.scope as UUID-verified simulator processes, while
    failing closed on shared cgroups, other scopes, conflicting UUIDs, foreign UIDs, or live
    processes with unreadable cgroup/environ files."""
    import errno as errno_mod
    import signal as signal_mod

    from simbox.turbo import freeze as turbo_freeze
    from simbox.turbo import pool as turbo_pool
    from simbox.turbo.freeze import FreezeIdentityMismatchError

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    paths = SimboxPaths(home=tmp_path / "home")
    fake_proc = tmp_path / "proc"
    my_uid = os.geteuid()
    monkeypatch.setattr(os, "getpid", lambda: 99991)
    monkeypatch.setattr(os, "getppid", lambda: 99990)

    scope_a = "/user.slice/user-1000.slice/user@1000.service/x86sim.slice/x86sim-80000.scope"
    helper_cg = {
        "same_scope": scope_a,
        "unnamed_helper_in_scope": scope_a,
        "shared_cgroup": "/user.slice/user-1000.slice/app.slice/t3code.scope",
        "slice_only": "/user.slice/user-1000.slice/user@1000.service/x86sim.slice",
        "other_scope": (
            "/user.slice/user-1000.slice/user@1000.service/x86sim.slice/x86sim-99999.scope"
        ),
        "poisoned_uuid": scope_a,
        "poisoned_uid": scope_a,
        "unreadable_cgroup_live": scope_a,
        "unreadable_environ_live": scope_a,
        "matched_exited_before_scan": scope_a,
    }[case]

    def _mk_proc(
        pid: int,
        *,
        uid: int = my_uid,
        start: int,
        cmdline: bytes,
        env: bytes = b"",
        cgroup: str | None = None,
    ) -> Path:
        pdir = fake_proc / str(pid)
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "status").write_text(
            f"Name:\tx86sim\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n",
            encoding="utf-8",
        )
        (pdir / "stat").write_text(
            f"{pid} (x86sim) S " + " ".join(["0"] * 18) + f" {start} 0 0\n",
            encoding="utf-8",
        )
        (pdir / "cmdline").write_bytes(cmdline)
        (pdir / "environ").write_bytes(env)
        if cgroup is not None:
            (pdir / "cgroup").write_text(f"0::{cgroup}\n", encoding="utf-8")
        return pdir

    # UUID-verified launchd_sim inside dedicated scope_a
    _mk_proc(
        80010,
        start=101,
        cmdline=b"/opt/x86sim/RuntimeRoot/sbin/launchd_sim\x00/var/device-a64-iphone18/plist\x00",
        env=f"SIMULATOR_UDID={udid_a}\x00".encode(),
        cgroup=scope_a,
    )
    # Device-path helper (mtlvk) with no UUID in its own env/cmdline
    _mk_proc(
        80020,
        start=202,
        cmdline=b"/home/u/.local/share/x86sim/linux/mtlvk/target/release/mtlvk\x00/home/u/.local/share/x86sim/var/run-a64-iphone18/mtlvk.sock\x00",
        env=b"PATH=/usr/bin\x00",
        cgroup=helper_cg,
    )
    if case == "unnamed_helper_in_scope":
        # Unnamed x86sim runtime helper in scope_a (included) vs another in an unrelated scope.
        _mk_proc(
            80025,
            start=250,
            cmdline=b"/opt/x86sim/linux/simaudio\x00--daemon\x00",
            env=b"PATH=/usr/bin\x00",
            cgroup=scope_a,
        )
        _mk_proc(
            80026,
            start=260,
            cmdline=b"/opt/x86sim/linux/simaudio\x00--other\x00",
            env=b"PATH=/usr/bin\x00",
            cgroup="/user.slice/user-1000.slice/user@1000.service/x86sim.slice/x86sim-99999.scope",
        )
    elif case == "poisoned_uuid":
        _mk_proc(
            80030,
            start=303,
            cmdline=b"/usr/bin/helper\x00",
            env=f"SIMULATOR_UDID={udid_b}\x00".encode(),
            cgroup=scope_a,
        )
    elif case == "poisoned_uid":
        _mk_proc(
            80030,
            uid=my_uid + 1,
            start=303,
            cmdline=b"/usr/bin/helper\x00",
            cgroup=scope_a,
        )
    elif case == "unreadable_cgroup_live":
        _mk_proc(
            80030,
            uid=my_uid + 1,
            start=303,
            cmdline=b"/usr/bin/helper\x00",
            cgroup=None,
        )
        monkeypatch.setattr(
            turbo_freeze,
            "_probe_pid_liveness_independent",
            lambda p: "permission_denied" if p == 80030 else "live",
        )
    elif case == "unreadable_environ_live":
        _mk_proc(
            80030,
            start=303,
            cmdline=b"/usr/bin/helper\x00",
            cgroup=scope_a,
        )
        real_read_env = turbo_freeze._read_proc_environ

        def _env_fault(pid: int, **kw: Any) -> dict[str, str]:
            if pid == 80030 and kw.get("raise_on_io_error"):
                raise PermissionError(errno_mod.EACCES, "environ unreadable")
            return real_read_env(pid, **kw)

        monkeypatch.setattr(turbo_freeze, "_read_proc_environ", _env_fault)
        monkeypatch.setattr(
            turbo_freeze,
            "_probe_pid_liveness_independent",
            lambda _p: "live",
        )
    elif case == "matched_exited_before_scan":
        # Matched PID 80010 exits after supplying candidate_scopes before the scope scan reads it.
        real_read_uid = turbo_freeze._read_proc_uid_and_starttime
        uid_reads = [0]

        def _uid_exits_on_scan(pid: int, **kw: Any) -> tuple[int, int] | None:
            if pid == 80010:
                uid_reads[0] += 1
                if uid_reads[0] >= 2:
                    return None
            return real_read_uid(pid, **kw)

        monkeypatch.setattr(turbo_freeze, "_read_proc_uid_and_starttime", _uid_exits_on_scan)
        monkeypatch.setattr(
            turbo_freeze,
            "_probe_pid_liveness_independent",
            lambda p: "exited" if p == 80010 else "live",
        )

    fd_to_pid_st: dict[int, tuple[int, int]] = {}
    signals: list[tuple[int, int]] = []

    def _open_pidfd(pid: int, _uid: int, st: int, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        fd_to_pid_st[fd] = (pid, st)
        return fd

    def _send_sig(fd: int, sig: int, *_a: Any) -> None:
        pid, st = fd_to_pid_st[fd]
        signals.append((pid, int(sig)))
        state_ch = "T" if sig == signal_mod.SIGSTOP else "S"
        (fake_proc / str(pid) / "stat").write_text(
            f"{pid} (x86sim) {state_ch} " + " ".join(["0"] * 18) + f" {st} 0 0\n",
            encoding="utf-8",
        )

    monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", _open_pidfd)
    monkeypatch.setattr(signal_mod, "pidfd_send_signal", _send_sig, raising=False)

    client = NativeTurboClient(
        paths=paths,
        list_devices_fn=lambda: [{"name": "iphone18", "id": udid_a, "state": "Running"}],
    )
    monkeypatch.setattr(
        client,
        "ps",
        lambda *_a, **_kw: {"phone": "iphone18", "processes": [{"host_pid": 80010}]},
    )

    if case == "same_scope":
        rec = client.freeze_device(
            "iphone18", proc_root=fake_proc, expected_uuid=udid_a, exclusive_cgroup=False
        )
        assert rec.device_uuid == udid_a
        assert rec.pids == ((80010, 101), (80020, 202))
        assert signals == [(80010, int(signal_mod.SIGSTOP)), (80020, int(signal_mod.SIGSTOP))]
    elif case == "unnamed_helper_in_scope":
        rec = client.freeze_device(
            "iphone18", proc_root=fake_proc, expected_uuid=udid_a, exclusive_cgroup=False
        )
        assert rec.device_uuid == udid_a
        assert rec.pids == ((80010, 101), (80020, 202), (80025, 250))
        assert signals == [
            (80010, int(signal_mod.SIGSTOP)),
            (80020, int(signal_mod.SIGSTOP)),
            (80025, int(signal_mod.SIGSTOP)),
        ]
    else:
        with pytest.raises(FreezeIdentityMismatchError):
            client.freeze_device(
                "iphone18", proc_root=fake_proc, expected_uuid=udid_a, exclusive_cgroup=False
            )
        assert signals == []
        assert not (paths.native_freeze_dir / "iphone18.json").exists()


def test_linux_pidfd_syscall_fallback_when_stdlib_attrs_absent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When standalone Linux Python builds omit os.pidfd_open / signal.pidfd_send_signal,
    direct SYS_pidfd_open / SYS_pidfd_send_signal fallbacks dispatch syscalls and map errno."""
    import ctypes
    import errno as errno_mod
    import signal as signal_mod

    from simbox.turbo import freeze as turbo_freeze
    from simbox.turbo.freeze import (
        _SYS_PIDFD_OPEN,
        _SYS_PIDFD_SEND_SIGNAL,
        _pidfd_open,
        _pidfd_send_signal,
    )

    monkeypatch.delattr(os, "pidfd_open", raising=False)
    monkeypatch.delattr(signal_mod, "pidfd_send_signal", raising=False)

    calls: list[tuple[int, tuple[int | None, ...]]] = []

    class _FakeLibc:
        def syscall(self, nr: Any, *args: Any) -> int:
            raw_nr = int(nr.value)
            raw_args = tuple(a.value for a in args)
            calls.append((raw_nr, raw_args))
            if raw_nr == _SYS_PIDFD_OPEN:
                pid_val = raw_args[0]
                if pid_val == 4242:
                    return 17
                if pid_val == 9999:
                    ctypes.set_errno(errno_mod.ESRCH)
                    return -1
            if raw_nr == _SYS_PIDFD_SEND_SIGNAL:
                fd_val, sig_val = raw_args[0], raw_args[1]
                if fd_val == 17 and sig_val == int(signal_mod.SIGSTOP):
                    return 0
                ctypes.set_errno(errno_mod.EPERM)
                return -1
            ctypes.set_errno(errno_mod.ENOSYS)
            return -1

    monkeypatch.setattr(turbo_freeze, "_load_linux_pidfd_libc", lambda: _FakeLibc())

    assert _pidfd_open(4242, 0) == 17
    _pidfd_send_signal(17, int(signal_mod.SIGSTOP))
    assert calls == [
        (_SYS_PIDFD_OPEN, (4242, 0)),
        (_SYS_PIDFD_SEND_SIGNAL, (17, int(signal_mod.SIGSTOP), None, 0)),
    ]

    with pytest.raises(ProcessLookupError):
        _pidfd_open(9999, 0)

    with pytest.raises(PermissionError):
        _pidfd_send_signal(18, int(signal_mod.SIGCONT))

    monkeypatch.setattr(turbo_freeze, "_load_linux_pidfd_libc", lambda: None)
    with pytest.raises(OSError, match="pidfd_open is unavailable") as exc_open:
        _pidfd_open(4242, 0)
    assert exc_open.value.errno == errno_mod.ENOSYS
    with pytest.raises(OSError, match="pidfd_send_signal is unavailable") as exc_send:
        _pidfd_send_signal(17, int(signal_mod.SIGSTOP))
    assert exc_send.value.errno == errno_mod.ENOSYS
