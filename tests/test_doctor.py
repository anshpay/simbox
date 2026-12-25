from __future__ import annotations

import json
import os
import subprocess
import tomllib
from pathlib import Path
from unittest.mock import patch

import pytest

from simbox.doctor import (
    CheckResult,
    DoctorReport,
    HostInfo,
    Severity,
    _check_disk,
    _check_engine,
    _check_host_libs,
    _check_kernel,
    _check_vulkan,
    format_doctor_report,
    parse_kernel_version,
    parse_ldconfig_libs,
    parse_meminfo,
    parse_mount_fstype,
    parse_vulkaninfo_summary,
    run_doctor,
)
from simbox.errors import HostCheckError
from simbox.paths import SimboxPaths
from simbox.profiles import get_profile


def _mount_escape(path: Path) -> str:
    return (
        str(path.resolve())
        .replace("\\", r"\134")
        .replace(" ", r"\040")
        .replace("\t", r"\011")
        .replace("\n", r"\012")
        .replace("\r", r"\015")
    )


def _toml_str(value: Path | str) -> str:
    return json.dumps(str(value), ensure_ascii=False)


class TestKernelVersionParsing:
    @pytest.mark.parametrize(
        ("release", "expected"),
        [
            ("7.1.9", (7, 1, 9)),
            ("7.2.0", (7, 2, 0)),
            ("7.2.15-4-omarchy", (7, 2, 15)),
            ("7.2-rc1", (7, 2, 0)),
            ("7.2+custom", (7, 2, 0)),
            ("7.2.0.1", (7, 2, 0)),
            ("6.12.8-arch1-1", (6, 12, 8)),
        ],
    )
    def test_valid_kernel_releases(self, release: str, expected: tuple[int, int, int]) -> None:
        assert parse_kernel_version(release) == expected

    @pytest.mark.parametrize(
        "bad_release",
        ["", "linux", "v7.2.0", "abc.def", "7.2foo", "7.2.15abc", "7.2a"],
    )
    def test_invalid_kernel_releases(self, bad_release: str) -> None:
        with pytest.raises(HostCheckError):
            parse_kernel_version(bad_release)

    def test_check_kernel_thresholds(self) -> None:
        res_old, ver_old = _check_kernel("7.1.99-arch1-1")
        assert res_old.severity is Severity.FAIL
        assert ver_old == (7, 1, 99)

        res_min, ver_min = _check_kernel("7.2.0")
        assert res_min.severity is Severity.OK
        assert ver_min == (7, 2, 0)

        res_omarchy, ver_omarchy = _check_kernel("7.2.15-4-omarchy")
        assert res_omarchy.severity is Severity.OK
        assert ver_omarchy == (7, 2, 15)


class TestMeminfoParsing:
    def test_parse_meminfo_standard(self) -> None:
        sample = """\
MemTotal:       16777216 kB
MemFree:          602236 kB
SwapTotal:      33554432 kB
SwapFree:       29896756 kB
"""
        ram_gib, swap_gib = parse_meminfo(sample)
        assert ram_gib == pytest.approx(16.0)
        assert swap_gib == pytest.approx(32.0)

    def test_parse_meminfo_without_swap(self) -> None:
        ram_gib, swap_gib = parse_meminfo("MemTotal:        8388608 kB\n")
        assert ram_gib == pytest.approx(8.0)
        assert swap_gib == 0.0

    def test_parse_meminfo_missing_memtotal(self) -> None:
        with pytest.raises(HostCheckError):
            parse_meminfo("SwapTotal: 1048576 kB\n")


class TestVulkaninfoParsing:
    def test_parse_single_radv_gpu(self) -> None:
        sample = """\
==========
VULKANINFO
==========

Devices:
========
GPU0:
\tapiVersion         = 1.4.354
\tdriverVersion      = 26.2.5
\tvendorID           = 0x1002
\tdeviceID           = 0x1638
\tdeviceType         = PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU
\tdeviceName         = AMD Radeon Graphics (RADV RENOIR)
\tdriverName         = radv
\tdriverInfo         = Mesa 26.2.5-arch1.1
"""
        gpus = parse_vulkaninfo_summary(sample)
        assert len(gpus) == 1
        assert gpus[0]["id"] == "GPU0"
        assert gpus[0]["device_name"] == "AMD Radeon Graphics (RADV RENOIR)"
        assert gpus[0]["driver_name"] == "radv"
        assert gpus[0]["api_version"] == "1.4.354"
        assert gpus[0]["device_type"] == "PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU"

    def test_parse_multiple_gpus_and_stops_at_next_section(self) -> None:
        sample = """\
Devices:
========
GPU0:
\tdeviceName = AMD Radeon RX 7800 XT
\tdriverName = radv
\tapiVersion = 1.4.300
\tdeviceType = PHYSICAL_DEVICE_TYPE_DISCRETE_GPU
GPU1:
\tdeviceName = llvmpipe (LLVM 19.1.7, 256 bits)
\tdriverName = llvmpipe
\tapiVersion = 1.4.300
\tdeviceType = PHYSICAL_DEVICE_TYPE_CPU

Device Groups:
==============
Group 0:
\tdeviceName = Should Not Overwrite GPU1
Presentable Surfaces:
=====================
\tdeviceName = Also Ignored
"""
        gpus = parse_vulkaninfo_summary(sample)
        assert len(gpus) == 2
        assert gpus[0]["device_name"] == "AMD Radeon RX 7800 XT"
        assert gpus[1]["device_name"] == "llvmpipe (LLVM 19.1.7, 256 bits)"

    def test_ignores_empty_gpu_entry_without_name_or_api(self) -> None:
        sample = """\
Devices:
========
GPU0:
\tvendorID = 0x1002
GPU1:
\tdeviceName = AMD Radeon Graphics
"""
        gpus = parse_vulkaninfo_summary(sample)
        assert len(gpus) == 1
        assert gpus[0]["id"] == "GPU1"

    def test_parse_empty_vulkaninfo(self) -> None:
        assert parse_vulkaninfo_summary("ERROR: Cannot create Vulkan instance\n") == []

    @pytest.mark.parametrize("sw_name", ["lavapipe", "SwiftShader Device (Subzero)"])
    def test_check_vulkan_flags_software_renderers_and_sets_locale(self, sw_name: str) -> None:
        stdout = f"""\
Devices:
========
GPU0:
\tdeviceName = {sw_name}
\tdriverName = {sw_name.lower().split()[0]}
\tapiVersion = 1.3.290
\tdeviceType = PHYSICAL_DEVICE_TYPE_OTHER
"""
        fake_proc = subprocess.CompletedProcess(
            args=["/usr/bin/vulkaninfo", "--summary"],
            returncode=0,
            stdout=stdout,
            stderr="",
        )
        with (
            patch("simbox.doctor.shutil.which", return_value="/usr/bin/vulkaninfo"),
            patch("simbox.doctor.subprocess.run", return_value=fake_proc) as mock_run,
        ):
            check, gpus = _check_vulkan()

        assert check.severity is Severity.WARN
        assert len(gpus) == 1
        assert mock_run.call_args.kwargs["env"]["LC_ALL"] == "C"

    def test_check_vulkan_surfaces_nonzero_exit_when_no_gpus(self) -> None:
        fake_proc = subprocess.CompletedProcess(
            args=["/usr/bin/vulkaninfo", "--summary"],
            returncode=1,
            stdout="",
            stderr="ERROR_INITIALIZATION_FAILED\n",
        )
        with (
            patch("simbox.doctor.shutil.which", return_value="/usr/bin/vulkaninfo"),
            patch("simbox.doctor.subprocess.run", return_value=fake_proc),
        ):
            check, gpus = _check_vulkan()

        assert check.severity is Severity.FAIL
        assert "exit 1" in check.summary
        assert gpus == ()


class TestMountFstypeParsing:
    SAMPLE_MOUNTS = """\
rootfs / rootfs rw 0 0
/dev/mapper/linux_root / btrfs rw,noatime,subvol=/@ 0 0
/dev/mapper/linux_root /home btrfs rw,noatime,subvol=/@home 0 0
/dev/nvme0n1p4 /home/user/fast xfs rw,noatime 0 0
/dev/sda1 /home2 ext4 rw,relatime 0 0
/dev/sdb1 /mnt/my\\040drive btrfs rw 0 0
"""

    def test_nested_btrfs_and_xfs_longest_match(self) -> None:
        assert parse_mount_fstype(self.SAMPLE_MOUNTS, Path("/var/lib/simbox")) == "btrfs"
        assert (
            parse_mount_fstype(self.SAMPLE_MOUNTS, Path("/home/user/.local/share/simbox"))
            == "btrfs"
        )
        assert parse_mount_fstype(self.SAMPLE_MOUNTS, Path("/home/user/fast/vms")) == "xfs"

    def test_prefix_boundary_not_confused(self) -> None:
        assert parse_mount_fstype(self.SAMPLE_MOUNTS, Path("/home2/data")) == "ext4"
        assert parse_mount_fstype(self.SAMPLE_MOUNTS, Path("/home20/data")) == "btrfs"

    def test_octal_escaped_mountpoint(self) -> None:
        assert parse_mount_fstype(self.SAMPLE_MOUNTS, Path("/mnt/my drive/simbox")) == "btrfs"

    def test_handles_double_slash_dotdot_and_relative_paths(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert parse_mount_fstype(self.SAMPLE_MOUNTS, Path("//home/user/fast")) == "xfs"
        assert parse_mount_fstype(self.SAMPLE_MOUNTS, Path("/home/user/fast/sub/..")) == "xfs"
        assert parse_mount_fstype(self.SAMPLE_MOUNTS, Path("/home2/..")) == "btrfs"
        monkeypatch.setattr(Path, "cwd", classmethod(lambda cls: Path("/home/user/fast")))
        assert parse_mount_fstype(self.SAMPLE_MOUNTS, Path("vms/disk")) == "xfs"
        assert parse_mount_fstype(self.SAMPLE_MOUNTS, Path("../other")) == "btrfs"

    def test_empty_mounts_returns_none(self) -> None:
        assert parse_mount_fstype("", Path("/home/user")) is None


class TestLdconfigParsingAndHostLibs:
    def test_extracts_64bit_libs_and_skips_32bit_including_fedora_usr_lib(self) -> None:
        sample = """\
3497 libs found in cache `/etc/ld.so.cache'
\tlibvulkan.so.1 (libc6,x86-64) => /usr/lib64/libvulkan.so.1
\tlibvulkan.so.1 (libc6) => /usr/lib32/libvulkan.so.1
\tlibonly32fedora.so.0 (libc6) => /usr/lib/libonly32fedora.so.0
\tlibonly32.so.0 (libc6) => /usr/lib32/libonly32.so.0
\tlibi386.so.1 (libc6) => /usr/lib/i386-linux-gnu/libi386.so.1
\tlibSDL3.so.0 (libc6,x86-64) => /usr/lib/libSDL3.so.0
"""
        libs = parse_ldconfig_libs(sample, machine="x86_64")
        assert "libvulkan.so.1" in libs
        assert "libSDL3.so.0" in libs
        assert "libonly32fedora.so.0" not in libs
        assert "libonly32.so.0" not in libs
        assert "libi386.so.1" not in libs

    def test_extracts_aarch64_abi_libs(self) -> None:
        sample = """\
\tlibvulkan.so.1 (libc6,AArch64) => /usr/lib/aarch64-linux-gnu/libvulkan.so.1
\tlibarm32.so.0 (libc6,hard-float) => /usr/lib/arm-linux-gnueabihf/libarm32.so.0
"""
        libs = parse_ldconfig_libs(sample, machine="aarch64")
        assert libs == {"libvulkan.so.1"}

    def test_check_host_libs_handles_nonzero_ldconfig_and_sets_locale(self) -> None:
        fake_proc = subprocess.CompletedProcess(
            args=["/sbin/ldconfig", "-p"],
            returncode=1,
            stdout="",
            stderr="Can't open cache file /etc/ld.so.cache",
        )
        with (
            patch("simbox.doctor.shutil.which", return_value="/sbin/ldconfig"),
            patch("simbox.doctor.subprocess.run", return_value=fake_proc) as mock_run,
        ):
            result = _check_host_libs()

        assert result.severity is Severity.WARN
        assert "exit 1" in result.summary
        assert "Missing 8" not in result.summary
        assert mock_run.call_args.kwargs["env"]["LC_ALL"] == "C"


class TestDoctorReportAndRunner:
    def test_report_ok_and_formatting(self) -> None:
        host = HostInfo(
            kernel_release="7.2.15-4-omarchy",
            kernel_version=(7, 2, 15),
            arch="x86_64",
            cpu_count=12,
            ram_total_gib=15.0,
            swap_total_gib=30.0,
            disk_free_gib=250.0,
            disk_fstype="btrfs",
            gpus=({"id": "GPU0", "device_name": "AMD RADV"},),
        )
        ok_report = DoctorReport(
            host=host,
            checks=(
                CheckResult("kernel", Severity.OK, "Linux 7.2.15-4-omarchy"),
                CheckResult("engine", Severity.WARN, "Not installed", fix_hint="Run install"),
            ),
            profile_name="macos27-arm64",
        )
        assert ok_report.ok is True
        assert ok_report.has_warnings is True
        formatted = format_doctor_report(ok_report)
        assert "macos27-arm64" in formatted
        assert "[OK]" in formatted
        assert "[WARN]" in formatted
        assert "READY WITH WARNINGS" in formatted

        fail_report = DoctorReport(
            host=host,
            checks=(CheckResult("kernel", Severity.FAIL, "Too old", fix_hint="Upgrade kernel"),),
        )
        assert fail_report.ok is False
        assert "FAILED" in format_doctor_report(fail_report)
        data = fail_report.to_dict()
        assert data["ok"] is False
        assert data["checks"][0]["severity"] == "fail"

    def test_run_doctor_detects_old_kernel_failure_with_targeted_mocks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        fake_kvm = tmp_path / "dev_kvm"
        fake_udmabuf = tmp_path / "dev_udmabuf"
        fake_meminfo = tmp_path / "proc_meminfo"
        fake_mounts = tmp_path / "proc_mounts"
        fake_kvm.write_text("", encoding="utf-8")
        fake_udmabuf.write_text("", encoding="utf-8")
        fake_meminfo.write_text(
            "MemTotal:       16777216 kB\nSwapTotal:       8388608 kB\n", encoding="utf-8"
        )
        fake_mounts.write_text("/dev/root / btrfs rw 0 0\n", encoding="utf-8")

        monkeypatch.setattr("simbox.doctor._DEV_KVM", fake_kvm)
        monkeypatch.setattr("simbox.doctor._DEV_UDMABUF", fake_udmabuf)
        monkeypatch.setattr("simbox.doctor._PROC_MEMINFO", fake_meminfo)
        monkeypatch.setattr("simbox.doctor._PROC_MOUNTS", fake_mounts)

        disk_ok = type("Usage", (), {"total": 500 * 1024**3, "used": 0, "free": 250 * 1024**3})()
        with (
            patch("simbox.doctor.platform.release", return_value="6.8.12-generic"),
            patch("simbox.doctor.shutil.disk_usage", return_value=disk_ok),
            patch("simbox.doctor.shutil.which", return_value=None),
            patch(
                "simbox.doctor._check_host_libs",
                return_value=CheckResult(
                    name="shared_libs", severity=Severity.OK, summary="mocked libs ok"
                ),
            ),
        ):
            report = run_doctor(paths)

        assert report.ok is False
        kernel_check = next(c for c in report.checks if c.name == "kernel")
        assert kernel_check.severity is Severity.FAIL
        assert report.host.ram_total_gib == pytest.approx(16.0)
        assert report.host.disk_fstype == "btrfs"
        assert os.path.exists(tmp_path)

    def test_run_doctor_with_profile_does_not_crash_when_meminfo_fails(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        fake_kvm = tmp_path / "dev_kvm"
        fake_udmabuf = tmp_path / "dev_udmabuf"
        missing_meminfo = tmp_path / "nonexistent_meminfo"
        fake_mounts = tmp_path / "proc_mounts"
        fake_kvm.write_text("", encoding="utf-8")
        fake_udmabuf.write_text("", encoding="utf-8")
        fake_mounts.write_text("/dev/root / btrfs rw 0 0\n", encoding="utf-8")

        monkeypatch.setattr("simbox.doctor._DEV_KVM", fake_kvm)
        monkeypatch.setattr("simbox.doctor._DEV_UDMABUF", fake_udmabuf)
        monkeypatch.setattr("simbox.doctor._PROC_MEMINFO", missing_meminfo)
        monkeypatch.setattr("simbox.doctor._PROC_MOUNTS", fake_mounts)

        disk_ok = type("Usage", (), {"total": 500 * 1024**3, "used": 0, "free": 250 * 1024**3})()
        with (
            patch("simbox.doctor.platform.release", return_value="7.2.15-4-omarchy"),
            patch("simbox.doctor.shutil.disk_usage", return_value=disk_ok),
            patch("simbox.doctor.shutil.which", return_value=None),
            patch(
                "simbox.doctor._check_host_libs",
                return_value=CheckResult(
                    name="shared_libs", severity=Severity.OK, summary="mocked libs ok"
                ),
            ),
        ):
            report = run_doctor(paths, profile_name="macos27-arm64")

        res_check = next(c for c in report.checks if c.name == "resources")
        assert res_check.severity is Severity.FAIL
        assert "/proc/meminfo" in res_check.summary

    def test_check_disk_catches_oserror(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path)
        with patch("simbox.doctor.shutil.disk_usage", side_effect=OSError("stale NFS handle")):
            check, free_gib, fstype = _check_disk(paths, 80)
        assert check.severity is Severity.FAIL
        assert "stale NFS handle" in check.detail
        assert free_gib == 0.0
        assert fstype is None

    def test_check_engine_verifies_profile_required_qemu_arch(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path)
        rel = paths.engine_releases_dir / "1.0.0"
        for rel_path in (
            "bin/reims-ctl",
            "bin/reims-restore",
            "bin/reims-util",
            "qemu/bin/qemu-system-x86_64",
            "qemu/bin/reims-vgpu-compile",
        ):
            target = rel / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("#!/bin/sh\n", encoding="utf-8")
            target.chmod(0o755)
        os.symlink(Path("releases") / "1.0.0", paths.engine_current_link)

        # x86_64 profile sees qemu-system-x86_64 -> OK
        res_x64 = _check_engine(paths, profile=get_profile("macos26-x64"))
        assert res_x64.severity is Severity.OK

        # arm64 profile requires qemu-system-aarch64 -> WARN
        res_arm64 = _check_engine(paths, profile=get_profile("macos27-arm64"))
        assert res_arm64.severity is Severity.WARN
        assert "qemu-system-aarch64" in res_arm64.summary


class TestHostPerformanceChecks:
    def test_check_mglru_missing_zero_and_nonzero(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.doctor import _check_mglru

        ttl_path = tmp_path / "min_ttl_ms"
        monkeypatch.setattr("simbox.doctor._SYS_MGLRU_MIN_TTL_MS", ttl_path)
        assert _check_mglru().severity is Severity.OK

        ttl_path.write_text("0\n", encoding="utf-8")
        res_zero = _check_mglru()
        assert res_zero.severity is Severity.OK
        assert "min_ttl_ms=0" in res_zero.summary

        ttl_path.write_text("1000\n", encoding="utf-8")
        res_warn = _check_mglru()
        assert res_warn.severity is Severity.WARN
        assert "echo 0 | sudo tee /sys/kernel/mm/lru_gen/min_ttl_ms" in res_warn.fix_hint

    def test_check_kvm_tuning_healthy_and_thp_never_warn(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.doctor import _check_kvm_tuning

        thp = tmp_path / "thp_enabled"
        shmem = tmp_path / "shmem_enabled"
        halt = tmp_path / "halt_poll_ns"
        avic = tmp_path / "avic"
        monkeypatch.setattr("simbox.doctor._SYS_THP_ENABLED", thp)
        monkeypatch.setattr("simbox.doctor._SYS_THP_SHMEM_ENABLED", shmem)
        monkeypatch.setattr("simbox.doctor._SYS_KVM_HALT_POLL_NS", halt)
        monkeypatch.setattr("simbox.doctor._SYS_KVM_AMD_AVIC", avic)

        thp.write_text("always [madvise] never\n", encoding="utf-8")
        shmem.write_text("always within_size [advise] never\n", encoding="utf-8")
        halt.write_text("200000\n", encoding="utf-8")
        avic.write_text("Y\n", encoding="utf-8")

        res_ok = _check_kvm_tuning()
        assert res_ok.severity is Severity.OK
        assert "madvise" in res_ok.summary
        assert "amd_avic=Y" in res_ok.detail

        thp.write_text("always madvise [never]\n", encoding="utf-8")
        res_warn = _check_kvm_tuning()
        assert res_warn.severity is Severity.WARN
        assert "[never]" in res_warn.summary

    def test_check_vm_storage_detects_unoptimized_btrfs_disks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.doctor import _check_vm_storage

        reims_data = tmp_path / "reims"
        reims_cfg = tmp_path / "reims_cfg"
        reims_cfg.mkdir(parents=True)
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", str(reims_cfg))
        mounts = tmp_path / "mounts"
        mounts.write_text(f"/dev/root {_mount_escape(tmp_path)} btrfs rw 0 0\n", encoding="utf-8")
        monkeypatch.setattr("simbox.doctor._PROC_MOUNTS", mounts)

        # No VMs yet -> OK
        assert _check_vm_storage().severity is Severity.OK

        # Create unregistered VM disk on btrfs without compression=none -> WARN with manual hint
        vm_dir = reims_data / "vms" / "macos26"
        vm_dir.mkdir(parents=True)
        (vm_dir / "vm.toml").write_text('name = "macos26"\ndisk = "disk.qcow2"\n', encoding="utf-8")
        (vm_dir / "disk.qcow2").write_bytes(b"qcow2")

        with patch("simbox.doctor.detect_btrfs_nocomp", return_value=False):
            res_unreg = _check_vm_storage()
        assert res_unreg.severity is Severity.WARN
        assert "macos26" in res_unreg.summary
        assert "btrfs property set" in res_unreg.fix_hint
        assert "simbox vm optimize macos26" not in res_unreg.fix_hint

        # Once registered in vms.toml with a valid CLI name -> targeted optimize hint
        (reims_cfg / "vms.toml").write_text(
            f'[[vm]]\nname = "macos26"\ndir = {_toml_str(vm_dir)}\n',
            encoding="utf-8",
        )
        with patch("simbox.doctor.detect_btrfs_nocomp", return_value=False):
            res_warn = _check_vm_storage()
        assert res_warn.severity is Severity.WARN
        assert "macos26" in res_warn.summary
        assert res_warn.fix_hint == "simbox vm optimize macos26"

        with patch("simbox.doctor.detect_btrfs_nocomp", return_value=True):
            res_ok = _check_vm_storage()
        assert res_ok.severity is Severity.OK
        assert "compression=none" in res_ok.summary

    def test_check_vm_storage_honors_vms_toml_dedup_symlinks_and_quotes_hint(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.doctor import _check_vm_storage

        reims_data = tmp_path / "reims_data"
        reims_cfg = tmp_path / "reims_cfg"
        reims_cfg.mkdir(parents=True)
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", str(reims_cfg))

        mounts = tmp_path / "mounts"
        mounts.write_text(f"/dev/root {_mount_escape(tmp_path)} btrfs rw 0 0\n", encoding="utf-8")
        monkeypatch.setattr("simbox.doctor._PROC_MOUNTS", mounts)

        # Custom VM dir registered in vms.toml with shell-metacharacter name
        custom_vm = tmp_path / "custom_vms" / "vm_custom"
        custom_vm.mkdir(parents=True)
        (custom_vm / "vm.toml").write_text(
            'name = "bad;name"\ndisk = "disk.img"\n', encoding="utf-8"
        )
        (custom_vm / "disk.img").write_bytes(b"raw")

        # Standard VM dir also referenced in vms.toml (should be deduplicated)
        std_vm = reims_data / "vms" / "stdvm"
        std_vm.mkdir(parents=True)
        (std_vm / "vm.toml").write_text('name = "stdvm"\ndisk = "disk.qcow2"\n', encoding="utf-8")
        (std_vm / "disk.qcow2").write_bytes(b"qcow2")

        # Symlinked vm.toml and symlinked disk must be skipped safely
        sym_toml_vm = reims_data / "vms" / "symtoml"
        sym_toml_vm.mkdir(parents=True)
        (sym_toml_vm / "vm.toml").symlink_to(std_vm / "vm.toml")
        (sym_toml_vm / "disk.qcow2").write_bytes(b"qcow2")

        sym_disk_vm = reims_data / "vms" / "symdisk"
        sym_disk_vm.mkdir(parents=True)
        (sym_disk_vm / "vm.toml").write_text(
            'name = "symdisk"\ndisk = "link.img"\n', encoding="utf-8"
        )
        (sym_disk_vm / "link.img").symlink_to(custom_vm / "disk.img")

        # Relative disk path escaping VM dir via intermediate symlinked subdir must be skipped
        outside_dir = tmp_path / "outside_disk_dir"
        outside_dir.mkdir()
        (outside_dir / "escaped.img").write_bytes(b"raw")
        sym_sub_vm = reims_data / "vms" / "symsub"
        sym_sub_vm.mkdir(parents=True)
        (sym_sub_vm / "sublink").symlink_to(outside_dir)
        (sym_sub_vm / "vm.toml").write_text(
            'name = "symsub"\ndisk = "sublink/escaped.img"\n', encoding="utf-8"
        )

        (reims_cfg / "vms.toml").write_text(
            f'[[vm]]\nname = "bad;name"\ndir = {_toml_str(custom_vm)}\n'
            f'[[vm]]\nname = "stdvm"\ndir = {_toml_str(std_vm)}\n',
            encoding="utf-8",
        )

        probed: list[Path] = []

        def fake_nocomp(p: Path) -> bool:
            probed.append(p)
            return p.parent == std_vm

        with patch("simbox.doctor.detect_btrfs_nocomp", side_effect=fake_nocomp):
            res = _check_vm_storage()

        assert res.severity is Severity.WARN
        assert len(probed) == 2  # custom_vm + deduplicated std_vm only (symlinks/escapes skipped)
        assert "bad;name" in res.summary
        assert "bad;name" not in res.fix_hint
        assert "btrfs property set" in res.fix_hint

    def test_doctor_handles_non_utf8_sysfs_mounts_meminfo_and_vm_toml(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.doctor import _check_kvm_tuning, _check_mglru, _check_vm_storage

        bad_bytes = b"\xff\xfe\x80\x81"
        bad_ttl = tmp_path / "min_ttl_ms"
        bad_ttl.write_bytes(bad_bytes)
        bad_thp = tmp_path / "thp_enabled"
        bad_thp.write_bytes(bad_bytes)
        bad_mounts = tmp_path / "mounts"
        bad_mounts.write_bytes(bad_bytes)

        monkeypatch.setattr("simbox.doctor._SYS_MGLRU_MIN_TTL_MS", bad_ttl)
        monkeypatch.setattr("simbox.doctor._SYS_THP_ENABLED", bad_thp)
        monkeypatch.setattr("simbox.doctor._PROC_MOUNTS", bad_mounts)

        assert _check_mglru().severity is Severity.OK
        assert _check_kvm_tuning().severity is Severity.OK

        check_disk, _free, fstype = _check_disk(SimboxPaths(home=tmp_path), 1)
        assert check_disk.name == "disk"
        assert fstype is None

        reims_data = tmp_path / "reims_bad"
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))
        bad_vm = reims_data / "vms" / "badvm"
        bad_vm.mkdir(parents=True)
        (bad_vm / "vm.toml").write_bytes(bad_bytes)
        assert _check_vm_storage().severity is Severity.OK

        # Valid mounts + non-UTF-8 vm.toml must not crash and must warn about incomplete discovery
        bad_mounts.write_text(
            f"/dev/root {_mount_escape(tmp_path)} btrfs rw 0 0\n", encoding="utf-8"
        )
        res_bad_toml = _check_vm_storage()
        assert res_bad_toml.severity is Severity.WARN
        assert "badvm" in res_bad_toml.summary
        assert "vm.toml" in res_bad_toml.summary

    def test_check_vm_storage_skips_bad_tilde_user_and_preserves_unstripped_disk_filename(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.doctor import _check_vm_storage

        reims_data = tmp_path / "reims_data"
        reims_cfg = tmp_path / "reims_cfg"
        reims_cfg.mkdir(parents=True)
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", str(reims_cfg))

        mounts = tmp_path / "mounts"
        mounts.write_text(f"/dev/root {_mount_escape(tmp_path)} btrfs rw 0 0\n", encoding="utf-8")
        monkeypatch.setattr("simbox.doctor._PROC_MOUNTS", mounts)

        valid_vm = tmp_path / "valid_vm "
        stripped_vm = tmp_path / "valid_vm"
        valid_vm.mkdir()
        stripped_vm.mkdir()
        # Both vms.toml dir AND disk filename have a trailing space; sibling stripped paths
        # must NOT be probed.
        spaced_disk = valid_vm / "guest.img "
        stripped_disk = valid_vm / "guest.img"
        spaced_disk.write_bytes(b"real-spaced-disk")
        stripped_disk.write_bytes(b"wrong-stripped-disk")
        (valid_vm / "vm.toml").write_text(
            'name = "validvm"\ndisk = "guest.img "\n',
            encoding="utf-8",
        )
        (stripped_vm / "guest.img ").write_bytes(b"wrong-stripped-dir-disk")
        (stripped_vm / "vm.toml").write_text(
            'name = "wrongvm"\ndisk = "guest.img "\n',
            encoding="utf-8",
        )

        # First entry uses a nonexistent ~user (triggers RuntimeError in Path.expanduser()),
        # second entry is valid and MUST still be discovered and checked.
        (reims_cfg / "vms.toml").write_text(
            '[[vm]]\nname = "ghost"\ndir = "~simbox_nonexistent_user_999999/vm"\n'
            f'[[vm]]\nname = "validvm"\ndir = {_toml_str(valid_vm)}\n',
            encoding="utf-8",
        )

        probed: list[Path] = []

        def fake_nocomp(p: Path) -> bool:
            probed.append(p)
            return False

        with patch("simbox.doctor.detect_btrfs_nocomp", side_effect=fake_nocomp):
            res = _check_vm_storage()

        assert res.severity is Severity.WARN
        assert "validvm" in res.summary
        assert probed == [spaced_disk]

    def test_check_vm_storage_reports_unverified_btrfs_flags_honestly(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.doctor import _check_vm_storage

        reims_data = tmp_path / "reims_unverified"
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))
        mounts = tmp_path / "mounts"
        mounts.write_text(f"/dev/root {_mount_escape(tmp_path)} btrfs rw 0 0\n", encoding="utf-8")
        monkeypatch.setattr("simbox.doctor._PROC_MOUNTS", mounts)

        vm_a = reims_data / "vms" / "vm_a"
        vm_b = reims_data / "vms" / "vm_b"
        for vm_dir, vm_name in ((vm_a, "vm_a"), (vm_b, "vm_b")):
            vm_dir.mkdir(parents=True)
            (vm_dir / "vm.toml").write_text(
                f'name = "{vm_name}"\ndisk = "disk.qcow2"\n', encoding="utf-8"
            )
            (vm_dir / "disk.qcow2").write_bytes(b"qcow2")

        # 1. All btrfs disks unverified (None) -> WARN, never claims compression=none
        with patch("simbox.doctor.detect_btrfs_nocomp", return_value=None):
            res_all_unverified = _check_vm_storage()
        assert res_all_unverified.severity is Severity.WARN
        assert "Could not verify btrfs compression flags on 2 VM disk(s)" in (
            res_all_unverified.summary
        )
        assert "All 2 btrfs" not in res_all_unverified.summary
        assert "vm_a" in res_all_unverified.detail
        assert "vm_b" in res_all_unverified.detail

        # 2. Mixed confirmed (True) + unverified (None) -> WARN reporting exact counts
        def fake_mixed_confirmed_unverified(p: Path) -> bool | None:
            return True if p.parent == vm_a else None

        with patch(
            "simbox.doctor.detect_btrfs_nocomp", side_effect=fake_mixed_confirmed_unverified
        ):
            res_partial = _check_vm_storage()
        assert res_partial.severity is Severity.WARN
        assert (
            "Confirmed compression=none on 1 btrfs VM disk(s); 1 could not be verified"
            in res_partial.summary
        )
        assert "vm_b" in res_partial.detail
        assert "vm_a" not in res_partial.detail

        # 3. Mixed unoptimized (False) + unverified (None) -> WARN naming both
        def fake_mixed_unopt_unverified(p: Path) -> bool | None:
            return False if p.parent == vm_a else None

        with patch("simbox.doctor.detect_btrfs_nocomp", side_effect=fake_mixed_unopt_unverified):
            res_both = _check_vm_storage()
        assert res_both.severity is Severity.WARN
        assert "vm_a" in res_both.summary
        assert "vm_b" in res_both.detail

        # 4. All confirmed (True) -> OK with exact count
        with patch("simbox.doctor.detect_btrfs_nocomp", return_value=True):
            res_ok = _check_vm_storage()
        assert res_ok.severity is Severity.OK
        assert res_ok.summary == "All 2 btrfs VM disk(s) have compression=none"


class TestArm64TcgDoctorCheck:
    def test_check_arm64_tcg_no_vms_and_healthy_vm_with_manifest_tb_size(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import json

        from simbox.doctor import _check_arm64_tcg

        paths = SimboxPaths(home=tmp_path / "simbox")
        reims_data = tmp_path / "reims_arm64"
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))

        # No arm64 VMs -> OK
        res_empty = _check_arm64_tcg(paths)
        assert res_empty.name == "arm64_tcg"
        assert res_empty.severity is Severity.OK
        assert res_empty.summary == "No arm64 vmapple VMs configured"

        # Stale source-manifest.json WITHOUT installed reims-ctl MUST NOT report tb-size=2048
        vm_dir = reims_data / "vms" / "macos27"
        vm_dir.mkdir(parents=True)
        (vm_dir / "vm.toml").write_text(
            'name = "macos27"\nprofile = "vmapple-arm64"\ncpus = 4\n[network]\nenabled = true\n',
            encoding="utf-8",
        )
        paths.engine_dir.mkdir(parents=True, exist_ok=True)
        (paths.engine_dir / "source-manifest.json").write_text(
            json.dumps({"source": "source", "tcg_tb_size_mb": 2048}),
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_uninstalled = _check_arm64_tcg(paths)
        assert res_uninstalled.severity is Severity.OK
        assert "tb-size=2048" not in res_uninstalled.summary

        # Healthy vmapple-arm64 VM + installed source build reims-ctl + source-manifest tb-size=2048
        cargo_bin = Path.home() / ".cargo" / "bin"
        cargo_bin.mkdir(parents=True, exist_ok=True)
        reims_ctl = cargo_bin / "reims-ctl"
        reims_ctl.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        reims_ctl.chmod(0o755)
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_ok = _check_arm64_tcg(paths)
        assert res_ok.severity is Severity.OK
        assert "tb-size=2048" in res_ok.summary

    def test_check_arm64_tcg_warns_network_disabled_and_high_cpus_on_x86_64(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.doctor import _check_arm64_tcg

        paths = SimboxPaths(home=tmp_path / "simbox")
        reims_data = tmp_path / "reims_arm64_warn"
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))

        # 1. network.enabled = false
        vm_net = reims_data / "vms" / "offline27"
        vm_net.mkdir(parents=True)
        (vm_net / "vm.toml").write_text(
            'name = "offline27"\nprofile = "vmapple-arm64"\ncpus = 4\n[network]\nenabled = false\n',
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_net = _check_arm64_tcg(paths)
        assert res_net.severity is Severity.WARN
        assert "network.enabled=false" in res_net.summary
        assert "00:05.0" in res_net.detail and "00:04.0" in res_net.detail
        assert "simbox engine install" in res_net.fix_hint
        assert "vm.toml" in res_net.fix_hint
        assert "reims-ctl set" not in res_net.fix_hint

        # 2. Add a second VM with cpus = 8 -> warns on both
        vm_cpu = reims_data / "vms" / "fast27"
        vm_cpu.mkdir(parents=True)
        (vm_cpu / "vm.toml").write_text(
            'name = "fast27"\nprofile = "vmapple-arm64"\ncpus = 8\n[network]\nenabled = true\n',
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_both = _check_arm64_tcg(paths)
        assert res_both.severity is Severity.WARN
        assert "offline27" in res_both.summary
        assert "fast27 (8 vCPUs)" in res_both.summary
        assert "Set cpus = 4 in the VM's vm.toml" in res_both.fix_hint
        assert "simbox vm optimize" not in res_both.fix_hint

        # 3. On native aarch64 host, network.enabled=false STILL warns (PCI 00:05.0 -> 00:04.0),
        #    while cpus = 8 does NOT warn.
        with patch("simbox.doctor.platform.machine", return_value="aarch64"):
            res_native_warn = _check_arm64_tcg(paths)
        assert res_native_warn.severity is Severity.WARN
        assert "offline27" in res_native_warn.summary
        assert "network.enabled=false" in res_native_warn.summary
        assert "00:05.0" in res_native_warn.detail
        assert "fast27" not in res_native_warn.summary
        assert "8 vCPUs" not in res_native_warn.summary

        # 4. Once network.enabled = true on all VMs, native aarch64 host returns OK even with cpus=8
        #    AND suppresses tb-size= even when a real installed source build + source-manifest.json
        #    advertising tcg_tb_size_mb=2048 exist on disk.
        import json

        paths.engine_dir.mkdir(parents=True, exist_ok=True)
        (paths.engine_dir / "source-manifest.json").write_text(
            json.dumps({"source": "source", "tcg_tb_size_mb": 2048}),
            encoding="utf-8",
        )
        cargo_bin = Path.home() / ".cargo" / "bin"
        cargo_bin.mkdir(parents=True, exist_ok=True)
        reims_ctl = cargo_bin / "reims-ctl"
        reims_ctl.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        reims_ctl.chmod(0o755)
        (vm_net / "vm.toml").write_text(
            'name = "offline27"\nprofile = "vmapple-arm64"\ncpus = 4\n[network]\nenabled = true\n',
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="aarch64"):
            res_native = _check_arm64_tcg(paths)
        assert res_native.severity is Severity.OK
        assert "native host" in res_native.summary
        assert "tb-size=" not in res_native.summary

    def test_run_doctor_includes_arm64_tcg_as_non_blocking_check(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        reims_data = tmp_path / "reims_isolated_doctor"
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))

        vm_dir = reims_data / "vms" / "macos27"
        vm_dir.mkdir(parents=True)
        (vm_dir / "vm.toml").write_text(
            'name = "macos27"\nprofile = "vmapple-arm64"\ncpus = 8\n[network]\nenabled = false\n',
            encoding="utf-8",
        )

        fake_kvm = tmp_path / "dev_kvm"
        fake_udmabuf = tmp_path / "dev_udmabuf"
        fake_meminfo = tmp_path / "proc_meminfo"
        fake_mounts = tmp_path / "proc_mounts"
        fake_kvm.write_text("", encoding="utf-8")
        fake_udmabuf.write_text("", encoding="utf-8")
        fake_meminfo.write_text(
            "MemTotal:       16777216 kB\nSwapTotal:       8388608 kB\n", encoding="utf-8"
        )
        fake_mounts.write_text("/dev/root / ext4 rw 0 0\n", encoding="utf-8")

        monkeypatch.setattr("simbox.doctor._DEV_KVM", fake_kvm)
        monkeypatch.setattr("simbox.doctor._DEV_UDMABUF", fake_udmabuf)
        monkeypatch.setattr("simbox.doctor._PROC_MEMINFO", fake_meminfo)
        monkeypatch.setattr("simbox.doctor._PROC_MOUNTS", fake_mounts)
        monkeypatch.setattr("simbox.doctor._SYS_MGLRU_MIN_TTL_MS", tmp_path / "missing_mglru")
        monkeypatch.setattr("simbox.doctor._SYS_THP_ENABLED", tmp_path / "missing_thp")
        monkeypatch.setattr("simbox.doctor._SYS_THP_SHMEM_ENABLED", tmp_path / "missing_shmem")
        monkeypatch.setattr("simbox.doctor._SYS_KVM_HALT_POLL_NS", tmp_path / "missing_halt")
        monkeypatch.setattr("simbox.doctor._SYS_KVM_AMD_AVIC", tmp_path / "missing_avic")

        disk_ok = type("Usage", (), {"total": 500 * 1024**3, "used": 0, "free": 250 * 1024**3})()
        with (
            patch("simbox.doctor.platform.release", return_value="7.2.15-4-omarchy"),
            patch("simbox.doctor.platform.machine", return_value="x86_64"),
            patch("simbox.doctor.os.cpu_count", return_value=8),
            patch("simbox.doctor.shutil.disk_usage", return_value=disk_ok),
            patch(
                "simbox.doctor._check_vulkan",
                return_value=(
                    CheckResult(name="vulkan", severity=Severity.OK, summary="mocked vulkan ok"),
                    ({"id": "GPU0", "device_name": "Mock GPU"},),
                ),
            ),
            patch(
                "simbox.doctor._check_host_libs",
                return_value=CheckResult(
                    name="shared_libs", severity=Severity.OK, summary="mocked libs ok"
                ),
            ),
            patch(
                "simbox.doctor._check_engine",
                return_value=CheckResult(
                    name="engine", severity=Severity.OK, summary="mocked engine ok"
                ),
            ),
        ):
            report = run_doctor(paths)

        arm64_check = next(c for c in report.checks if c.name == "arm64_tcg")
        assert arm64_check.severity is Severity.WARN
        assert "network.enabled=false" in arm64_check.summary
        assert "8 vCPUs" in arm64_check.summary
        assert report.ok is True
        assert report.has_warnings is True

    def test_check_arm64_tcg_symlinks_corrupt_manifest_types_riscv64_and_prebuilt(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import json

        from simbox.doctor import _check_arm64_tcg

        paths = SimboxPaths(home=tmp_path / "simbox_edge")
        reims_data = tmp_path / "reims_arm64_edge"
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))

        # 1. Symlinked vm.toml is refused (never reads target) and reported as incomplete discovery
        outside_toml = tmp_path / "outside.toml"
        outside_toml.write_text(
            'name = "sneaky"\nprofile = "vmapple-arm64"\ncpus = 8\n[network]\nenabled = false\n',
            encoding="utf-8",
        )
        sym_vm = reims_data / "vms" / "symvm"
        sym_vm.mkdir(parents=True)
        (sym_vm / "vm.toml").symlink_to(outside_toml)

        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_sym = _check_arm64_tcg(paths)
        assert res_sym.severity is Severity.WARN
        assert "symvm" in res_sym.summary
        assert "vm.toml" in res_sym.summary
        assert "sneaky" not in res_sym.summary
        assert "sneaky" not in res_sym.detail
        (sym_vm / "vm.toml").unlink()

        # 2. Corrupt source-manifest.json + non-bool network.enabled="false" + bool cpus=true
        paths.engine_dir.mkdir(parents=True, exist_ok=True)
        (paths.engine_dir / "source-manifest.json").write_text("{corrupt-json", encoding="utf-8")
        vm_types = reims_data / "vms" / "types27"
        vm_types.mkdir(parents=True)
        (vm_types / "vm.toml").write_text(
            'name = "types27"\nprofile = "vmapple-arm64"\ncpus = true\n'
            '[network]\nenabled = "false"\n',
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_types = _check_arm64_tcg(paths)
        assert res_types.severity is Severity.WARN
        assert "malformed cpus setting" in res_types.summary
        assert "malformed network.enabled setting" in res_types.summary
        assert "tb-size=" not in res_types.summary
        assert "tb-size=" not in res_types.detail

        # 3. Non-ARM64/non-x86_64 host arch (riscv64) is treated as TCG host (never "native host")
        (vm_types / "vm.toml").write_text(
            'name = "types27"\nprofile = "vmapple-arm64"\ncpus = 4\n[network]\nenabled = true\n',
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="riscv64"):
            res_rv_ok = _check_arm64_tcg(paths)
        assert res_rv_ok.severity is Severity.OK
        assert "native host" not in res_rv_ok.summary
        assert "<=4 vCPUs" in res_rv_ok.summary

        (vm_types / "vm.toml").write_text(
            'name = "types27"\nprofile = "vmapple-arm64"\ncpus = 8\n[network]\nenabled = false\n',
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="riscv64"):
            res_rv_warn = _check_arm64_tcg(paths)
        assert res_rv_warn.severity is Severity.WARN
        assert "network.enabled=false" in res_rv_warn.summary
        assert "8 vCPUs" in res_rv_warn.summary

        # 4. Prebuilt engine_current_link suppresses stale source-manifest.json tb-size
        (vm_types / "vm.toml").write_text(
            'name = "types27"\nprofile = "vmapple-arm64"\ncpus = 4\n[network]\nenabled = true\n',
            encoding="utf-8",
        )
        (paths.engine_dir / "source-manifest.json").write_text(
            json.dumps({"source": "source", "tcg_tb_size_mb": 2048}),
            encoding="utf-8",
        )
        cargo_bin = Path.home() / ".cargo" / "bin"
        cargo_bin.mkdir(parents=True, exist_ok=True)
        cargo_ctl = cargo_bin / "reims-ctl"
        cargo_ctl.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        cargo_ctl.chmod(0o755)

        rel_dir = paths.engine_releases_dir / "1.0.0"
        (rel_dir / "bin").mkdir(parents=True, exist_ok=True)
        prebuilt_ctl = rel_dir / "bin" / "reims-ctl"
        prebuilt_ctl.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        prebuilt_ctl.chmod(0o755)
        (rel_dir / "engine-manifest.json").write_text(
            json.dumps({"source": "prebuilt", "version": "1.0.0"}),
            encoding="utf-8",
        )
        os.symlink(Path("releases") / "1.0.0", paths.engine_current_link)
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_prebuilt = _check_arm64_tcg(paths)
        assert res_prebuilt.severity is Severity.OK
        assert "tb-size=2048" not in res_prebuilt.summary

    def test_doctor_handles_huge_int_and_symlink_manifest_and_calls_get_engine_status_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.doctor import _check_arm64_tcg
        from simbox.engine import get_engine_status as real_get_engine_status

        paths = SimboxPaths(home=tmp_path / "simbox_huge")
        reims_data = tmp_path / "reims_huge"
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))

        vm_dir = reims_data / "vms" / "macos27"
        vm_dir.mkdir(parents=True)
        (vm_dir / "vm.toml").write_text(
            'name = "macos27"\nprofile = "vmapple-arm64"\ncpus = 4\n[network]\nenabled = true\n',
            encoding="utf-8",
        )
        cargo_bin = Path.home() / ".cargo" / "bin"
        cargo_bin.mkdir(parents=True, exist_ok=True)
        reims_ctl = cargo_bin / "reims-ctl"
        reims_ctl.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        reims_ctl.chmod(0o755)

        paths.engine_dir.mkdir(parents=True, exist_ok=True)
        manifest_path = paths.engine_dir / "source-manifest.json"

        # 1. 5000-digit int in source-manifest.json does not crash _check_arm64_tcg or run_doctor
        manifest_path.write_text(
            '{"source": "source", "tcg_tb_size_mb": ' + ("9" * 5000) + "}",
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_huge = _check_arm64_tcg(paths)
        assert res_huge.severity is Severity.OK
        assert "tb-size=" not in res_huge.summary

        # 2. Symlinked source-manifest.json is safely ignored
        outside_manifest = tmp_path / "outside-manifest.json"
        outside_manifest.write_text(
            '{"source": "source", "tcg_tb_size_mb": 2048}', encoding="utf-8"
        )
        manifest_path.unlink()
        manifest_path.symlink_to(outside_manifest)
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_sym = _check_arm64_tcg(paths)
        assert res_sym.severity is Severity.OK
        assert "tb-size=" not in res_sym.summary
        manifest_path.unlink()

        # 3. run_doctor computes get_engine_status ONCE and shares it across engine/arm64 checks
        manifest_path.write_text('{"source": "source", "tcg_tb_size_mb": 2048}', encoding="utf-8")
        fake_kvm = tmp_path / "dev_kvm"
        fake_udmabuf = tmp_path / "dev_udmabuf"
        fake_meminfo = tmp_path / "proc_meminfo"
        fake_mounts = tmp_path / "proc_mounts"
        fake_kvm.write_text("", encoding="utf-8")
        fake_udmabuf.write_text("", encoding="utf-8")
        fake_meminfo.write_text(
            "MemTotal:       16777216 kB\nSwapTotal:       8388608 kB\n", encoding="utf-8"
        )
        fake_mounts.write_text("/dev/root / ext4 rw 0 0\n", encoding="utf-8")
        monkeypatch.setattr("simbox.doctor._DEV_KVM", fake_kvm)
        monkeypatch.setattr("simbox.doctor._DEV_UDMABUF", fake_udmabuf)
        monkeypatch.setattr("simbox.doctor._PROC_MEMINFO", fake_meminfo)
        monkeypatch.setattr("simbox.doctor._PROC_MOUNTS", fake_mounts)
        disk_ok = type("Usage", (), {"total": 500 * 1024**3, "used": 0, "free": 250 * 1024**3})()

        with (
            patch("simbox.doctor.platform.release", return_value="7.2.15-4-omarchy"),
            patch("simbox.doctor.platform.machine", return_value="x86_64"),
            patch("simbox.doctor.os.cpu_count", return_value=8),
            patch("simbox.doctor.shutil.disk_usage", return_value=disk_ok),
            patch(
                "simbox.doctor._check_vulkan",
                return_value=(
                    CheckResult(name="vulkan", severity=Severity.OK, summary="mocked vulkan ok"),
                    ({"id": "GPU0", "device_name": "Mock GPU"},),
                ),
            ),
            patch(
                "simbox.doctor._check_host_libs",
                return_value=CheckResult(
                    name="shared_libs", severity=Severity.OK, summary="mocked libs ok"
                ),
            ),
            patch("simbox.doctor.get_engine_status", wraps=real_get_engine_status) as spy_status,
        ):
            report = run_doctor(paths)

        spy_status.assert_called_once_with(paths)
        arm64_check = next(c for c in report.checks if c.name == "arm64_tcg")
        assert arm64_check.severity is Severity.OK
        assert "tb-size=2048" in arm64_check.summary

        # 4. run_doctor still succeeds if get_engine_status raises OSError or ValueError,
        #    and calls get_engine_status ONCE total (does NOT retry in _check_arm64_tcg).
        for exc in (OSError("I/O error"), ValueError("bad manifest")):
            with (
                patch("simbox.doctor.platform.release", return_value="7.2.15-4-omarchy"),
                patch("simbox.doctor.platform.machine", return_value="x86_64"),
                patch("simbox.doctor.os.cpu_count", return_value=8),
                patch("simbox.doctor.shutil.disk_usage", return_value=disk_ok),
                patch(
                    "simbox.doctor._check_vulkan",
                    return_value=(
                        CheckResult(
                            name="vulkan", severity=Severity.OK, summary="mocked vulkan ok"
                        ),
                        ({"id": "GPU0", "device_name": "Mock GPU"},),
                    ),
                ),
                patch(
                    "simbox.doctor._check_host_libs",
                    return_value=CheckResult(
                        name="shared_libs", severity=Severity.OK, summary="mocked libs ok"
                    ),
                ),
                patch("simbox.doctor.get_engine_status", side_effect=exc) as mock_err_status,
            ):
                rep_err = run_doctor(paths)
            mock_err_status.assert_called_once_with(paths)
            arm64_err = next(c for c in rep_err.checks if c.name == "arm64_tcg")
            assert arm64_err.severity is Severity.OK
            assert "tb-size=" not in arm64_err.summary

        # 5. Deeply nested JSON array in source-manifest.json does not crash with RecursionError
        #    (both real payload under the 256 KiB cap and deterministic json.loads mock)
        manifest_path.write_text("[" * 100_000 + "]" * 100_000, encoding="utf-8")
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_nested = _check_arm64_tcg(paths)
        assert res_nested.severity is Severity.OK
        assert "tb-size=" not in res_nested.summary

        manifest_path.write_text('{"source": "source", "tcg_tb_size_mb": 2048}', encoding="utf-8")
        with (
            patch("simbox.doctor.platform.machine", return_value="x86_64"),
            patch("json.loads", side_effect=RecursionError("max recursion depth")),
        ):
            res_nested_mock = _check_arm64_tcg(paths)
        assert res_nested_mock.severity is Severity.OK
        assert "tb-size=" not in res_nested_mock.summary

    def test_check_arm64_tcg_network_fix_hint_uses_discovered_reims_ctl_or_install_guidance(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import shlex

        from simbox.doctor import _check_arm64_tcg

        reims_data = tmp_path / "reims_net_hint"
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))
        vm_dir = reims_data / "vms" / "offline27"
        vm_dir.mkdir(parents=True)
        (vm_dir / "vm.toml").write_text(
            'name = "offline 27"\nprofile = "vmapple-arm64"\ncpus = 4\n'
            "[network]\nenabled = false\n",
            encoding="utf-8",
        )

        # 1. No reims-ctl installed -> guidance to install engine or edit vm.toml (no bare cmd)
        empty_paths = SimboxPaths(home=tmp_path / "simbox empty")
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_missing = _check_arm64_tcg(empty_paths)
        assert res_missing.severity is Severity.WARN
        assert "simbox engine install" in res_missing.fix_hint
        assert "vm.toml" in res_missing.fix_hint
        assert "reims-ctl set" not in res_missing.fix_hint

        # 2. Managed reims-ctl installed, but VM is NOT registered in vms.toml ->
        #    emit vm.toml edit guidance instead of a broken reims-ctl set command.
        spaced_paths = SimboxPaths(home=tmp_path / "simbox with spaces")
        rel_dir = spaced_paths.engine_releases_dir / "1.2.3"
        (rel_dir / "bin").mkdir(parents=True, exist_ok=True)
        managed_ctl = rel_dir / "bin" / "reims-ctl"
        managed_ctl.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        managed_ctl.chmod(0o755)
        os.symlink(Path("releases") / "1.2.3", spaced_paths.engine_current_link)

        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_unregistered = _check_arm64_tcg(spaced_paths)
        assert res_unregistered.severity is Severity.WARN
        assert "[network] enabled = true" in res_unregistered.fix_hint
        assert "vm.toml" in res_unregistered.fix_hint
        assert "reims-ctl set" not in res_unregistered.fix_hint

        # 3. Registered VM in vms.toml + managed reims-ctl path containing spaces ->
        #    shell-quoted path + shell-quoted registry VM name.
        reims_cfg = tmp_path / "reims_net_cfg"
        reims_cfg.mkdir(parents=True)
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", str(reims_cfg))
        (reims_cfg / "vms.toml").write_text(
            f'[[vm]]\nname = "offline 27"\ndir = {_toml_str(vm_dir)}\n',
            encoding="utf-8",
        )
        expected_cmd = (
            f"{shlex.quote(str(spaced_paths.engine_current_link / 'bin' / 'reims-ctl'))} "
            f"set {shlex.quote('offline 27')} --network true"
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_managed = _check_arm64_tcg(spaced_paths)
        assert res_managed.severity is Severity.WARN
        assert expected_cmd in res_managed.fix_hint

    def test_doctor_does_not_repeat_find_reims_ctl_on_failed_engine_status_and_guards_standalone(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.doctor import _check_arm64_tcg

        paths = SimboxPaths(home=tmp_path / "simbox_err_guard")
        reims_data = tmp_path / "reims_err_guard"
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))
        vm_dir = reims_data / "vms" / "offline27"
        vm_dir.mkdir(parents=True)
        (vm_dir / "vm.toml").write_text(
            'name = "offline27"\nprofile = "vmapple-arm64"\ncpus = 4\n[network]\nenabled = false\n',
            encoding="utf-8",
        )

        fake_kvm = tmp_path / "dev_kvm_err"
        fake_udmabuf = tmp_path / "dev_udmabuf_err"
        fake_meminfo = tmp_path / "proc_meminfo_err"
        fake_mounts = tmp_path / "proc_mounts_err"
        fake_kvm.write_text("", encoding="utf-8")
        fake_udmabuf.write_text("", encoding="utf-8")
        fake_meminfo.write_text(
            "MemTotal:       16777216 kB\nSwapTotal:       8388608 kB\n", encoding="utf-8"
        )
        fake_mounts.write_text("/dev/root / ext4 rw 0 0\n", encoding="utf-8")
        monkeypatch.setattr("simbox.doctor._DEV_KVM", fake_kvm)
        monkeypatch.setattr("simbox.doctor._DEV_UDMABUF", fake_udmabuf)
        monkeypatch.setattr("simbox.doctor._PROC_MEMINFO", fake_meminfo)
        monkeypatch.setattr("simbox.doctor._PROC_MOUNTS", fake_mounts)
        disk_ok = type("Usage", (), {"total": 500 * 1024**3, "used": 0, "free": 250 * 1024**3})()

        # 1. network.enabled = false when get_engine_status raises OSError in run_doctor:
        #    neither _check_engine nor _check_arm64_tcg re-runs find_reims_ctl / binary discovery.
        with (
            patch("simbox.doctor.platform.release", return_value="7.2.15-4-omarchy"),
            patch("simbox.doctor.platform.machine", return_value="x86_64"),
            patch("simbox.doctor.os.cpu_count", return_value=8),
            patch("simbox.doctor.shutil.disk_usage", return_value=disk_ok),
            patch(
                "simbox.doctor._check_vulkan",
                return_value=(
                    CheckResult(name="vulkan", severity=Severity.OK, summary="mocked vulkan ok"),
                    ({"id": "GPU0", "device_name": "Mock GPU"},),
                ),
            ),
            patch(
                "simbox.doctor._check_host_libs",
                return_value=CheckResult(
                    name="shared_libs", severity=Severity.OK, summary="mocked libs ok"
                ),
            ),
            patch("simbox.doctor.get_engine_status", side_effect=OSError("stat failed")),
            patch("simbox.doctor.find_reims_ctl") as mock_find_ctl,
            patch("simbox.doctor.find_qemu_binary") as mock_find_qemu,
            patch("simbox.doctor.find_engine_tool") as mock_find_tool,
        ):
            report = run_doctor(paths)

        mock_find_ctl.assert_not_called()
        mock_find_qemu.assert_not_called()
        mock_find_tool.assert_not_called()
        engine_chk = next(c for c in report.checks if c.name == "engine")
        assert engine_chk.severity is Severity.WARN
        arm64_chk = next(c for c in report.checks if c.name == "arm64_tcg")
        assert arm64_chk.severity is Severity.WARN
        assert "simbox engine install" in arm64_chk.fix_hint
        assert "vm.toml" in arm64_chk.fix_hint
        assert "reims-ctl set" not in arm64_chk.fix_hint

        # 2. Standalone _check_arm64_tcg when find_reims_ctl raises OSError (native arm64 host
        #    where resolved_status stays _ENGINE_STATUS_UNSET) falls back gracefully.
        with (
            patch("simbox.doctor.platform.machine", return_value="aarch64"),
            patch("simbox.doctor.find_reims_ctl", side_effect=OSError("permission denied")),
        ):
            res_standalone_arm = _check_arm64_tcg(paths)
        assert res_standalone_arm.severity is Severity.WARN
        assert "simbox engine install" in res_standalone_arm.fix_hint
        assert "vm.toml" in res_standalone_arm.fix_hint
        assert "reims-ctl set" not in res_standalone_arm.fix_hint

        # 3. Standalone _check_engine when binary discovery raises OSError/ValueError returns WARN.
        for exc in (OSError("EACCES"), ValueError("embedded NUL")):
            with patch("simbox.doctor.find_reims_ctl", side_effect=exc):
                res_eng = _check_engine(paths)
            assert res_eng.severity is Severity.WARN
            assert res_eng.name == "engine"

    def test_check_arm64_tcg_uses_registry_name_for_set_hint_and_bounds_oversized_cpus(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import shlex

        from simbox.doctor import _check_arm64_tcg

        reims_data = tmp_path / "reims_reg_bound"
        reims_cfg = tmp_path / "reims_cfg_bound"
        reims_cfg.mkdir(parents=True)
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", str(reims_cfg))

        paths = SimboxPaths(home=tmp_path / "simbox_reg_bound")
        rel_dir = paths.engine_releases_dir / "2.0.0"
        (rel_dir / "bin").mkdir(parents=True, exist_ok=True)
        managed_ctl = rel_dir / "bin" / "reims-ctl"
        managed_ctl.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        managed_ctl.chmod(0o755)
        os.symlink(Path("releases") / "2.0.0", paths.engine_current_link)

        # 1. Registry name differs from vm.toml name: hint MUST target registry name.
        vm_dir = tmp_path / "custom_vm_storage" / "dir1"
        vm_dir.mkdir(parents=True)
        (reims_cfg / "vms.toml").write_text(
            f'[[vm]]\nname = "vm-reg-name"\ndir = {_toml_str(vm_dir)}\n',
            encoding="utf-8",
        )
        (vm_dir / "vm.toml").write_text(
            'name = "different-name"\nprofile = "vmapple-arm64"\ncpus = 4\n'
            "[network]\nenabled = false\n",
            encoding="utf-8",
        )

        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_reg = _check_arm64_tcg(paths)

        expected_ctl = shlex.quote(str(paths.engine_current_link / "bin" / "reims-ctl"))
        assert res_reg.severity is Severity.WARN
        assert "different-name" in res_reg.summary
        assert f"{expected_ctl} set vm-reg-name --network true" in res_reg.fix_hint
        assert "different-name" not in res_reg.fix_hint

        # 2. Oversized hex cpus (5000 hex digits) + network.enabled=false on the same VM
        #    MUST NOT raise ValueError under int_max_str_digits and MUST report both issues.
        huge_hex = "0x" + ("f" * 5000)
        (vm_dir / "vm.toml").write_text(
            f'name = "different-name"\nprofile = "vmapple-arm64"\ncpus = {huge_hex}\n'
            "[network]\nenabled = false\n",
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_huge = _check_arm64_tcg(paths)
        assert res_huge.severity is Severity.WARN
        assert "network.enabled=false" in res_huge.summary
        assert "different-name (out-of-range vCPU count)" in res_huge.summary
        assert f"{expected_ctl} set" not in res_huge.fix_hint
        assert (
            "Fix invalid/missing fields and set [network] enabled = true in the VM's vm.toml"
            in res_huge.fix_hint
        )
        assert "simbox vm optimize" not in res_huge.fix_hint
        assert "Set cpus = 4 in the VM's vm.toml" in res_huge.fix_hint

        # Also verify run_doctor() succeeds cleanly on the same oversized cpus + disabled network.
        fake_kvm = tmp_path / "dev_kvm_huge"
        fake_udmabuf = tmp_path / "dev_udmabuf_huge"
        fake_meminfo = tmp_path / "proc_meminfo_huge"
        fake_mounts = tmp_path / "proc_mounts_huge"
        fake_kvm.write_text("", encoding="utf-8")
        fake_udmabuf.write_text("", encoding="utf-8")
        fake_meminfo.write_text(
            "MemTotal:       16777216 kB\nSwapTotal:       8388608 kB\n", encoding="utf-8"
        )
        fake_mounts.write_text("/dev/root / ext4 rw 0 0\n", encoding="utf-8")
        monkeypatch.setattr("simbox.doctor._DEV_KVM", fake_kvm)
        monkeypatch.setattr("simbox.doctor._DEV_UDMABUF", fake_udmabuf)
        monkeypatch.setattr("simbox.doctor._PROC_MEMINFO", fake_meminfo)
        monkeypatch.setattr("simbox.doctor._PROC_MOUNTS", fake_mounts)
        disk_ok = type("Usage", (), {"total": 500 * 1024**3, "used": 0, "free": 250 * 1024**3})()

        with (
            patch("simbox.doctor.platform.release", return_value="7.2.15-4-omarchy"),
            patch("simbox.doctor.platform.machine", return_value="x86_64"),
            patch("simbox.doctor.os.cpu_count", return_value=8),
            patch("simbox.doctor.shutil.disk_usage", return_value=disk_ok),
            patch(
                "simbox.doctor._check_vulkan",
                return_value=(
                    CheckResult(name="vulkan", severity=Severity.OK, summary="mocked vulkan ok"),
                    ({"id": "GPU0", "device_name": "Mock GPU"},),
                ),
            ),
            patch(
                "simbox.doctor._check_host_libs",
                return_value=CheckResult(
                    name="shared_libs", severity=Severity.OK, summary="mocked libs ok"
                ),
            ),
        ):
            report = run_doctor(paths)

        arm_chk = next(c for c in report.checks if c.name == "arm64_tcg")
        assert arm_chk.severity is Severity.WARN
        assert "network.enabled=false" in arm_chk.summary
        assert "out-of-range vCPU count" in arm_chk.summary

        # 3. Non-positive cpus (0 and -1) emit out-of-range warning with manual vm.toml hint
        #    (reims-ctl set cannot deserialize invalid cpus: u32).
        for bad_cpus in (0, -1):
            (vm_dir / "vm.toml").write_text(
                f'name = "different-name"\nprofile = "vmapple-arm64"\ncpus = {bad_cpus}\n'
                "[network]\nenabled = true\n",
                encoding="utf-8",
            )
            with patch("simbox.doctor.platform.machine", return_value="x86_64"):
                res_bad_cpus = _check_arm64_tcg(paths)
            assert res_bad_cpus.severity is Severity.WARN
            assert "different-name (out-of-range vCPU count)" in res_bad_cpus.summary
            assert "simbox vm optimize" not in res_bad_cpus.fix_hint
            assert "Set cpus = 4 in the VM's vm.toml" in res_bad_cpus.fix_hint

        # 4. cpus = 8 with malformed network table or network.enabled suppresses
        #    `simbox vm optimize` (reims-ctl set fails to deserialize malformed [network]).
        for bad_net_toml in (
            'name = "different-name"\nprofile = "vmapple-arm64"\ncpus = 8\nnetwork = "bad"\n',
            'name = "different-name"\nprofile = "vmapple-arm64"\ncpus = 8\n'
            '[network]\nenabled = "yes"\n',
        ):
            (vm_dir / "vm.toml").write_text(bad_net_toml, encoding="utf-8")
            with patch("simbox.doctor.platform.machine", return_value="x86_64"):
                res_bad_net = _check_arm64_tcg(paths)
            assert res_bad_net.severity is Severity.WARN
            assert "cpus > 4 on different-name (8 vCPUs)" in res_bad_net.summary
            assert "simbox vm optimize" not in res_bad_net.fix_hint
            assert "Set [network] enabled = true in the VM's vm.toml" in res_bad_net.fix_hint
            assert "Set cpus = 4 in the VM's vm.toml" in res_bad_net.fix_hint

    def test_check_arm64_tcg_validates_optimize_hint_sanitizes_reg_name_and_catches_resolve_loop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.doctor import _check_arm64_tcg, _check_vm_storage, _collect_reims_vm_dirs

        paths = SimboxPaths(home=tmp_path / "simbox_val_hint")
        reims_data = tmp_path / "reims_val_hint"
        reims_cfg = tmp_path / "cfg_val_hint"
        reims_cfg.mkdir(parents=True)
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", str(reims_cfg))

        # 1. Unregistered VM under <reims_data>/vms with cpus=8 -> falls back to vm.toml hint
        unreg_dir = reims_data / "vms" / "unreg27"
        unreg_dir.mkdir(parents=True)
        (unreg_dir / "vm.toml").write_text(
            'name = "unreg27"\nprofile = "vmapple-arm64"\ncpus = 8\n[network]\nenabled = true\n',
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_unreg = _check_arm64_tcg(paths)
        assert res_unreg.severity is Severity.WARN
        assert "Set cpus = 4 in the VM's vm.toml" in res_unreg.fix_hint
        assert "simbox vm optimize" not in res_unreg.fix_hint
        (unreg_dir / "vm.toml").unlink()

        # 2. Invalid registry names: '-' leading, spaced name, and control-char name
        for bad_reg_name, toml_escaped in (
            ("-leading-dash", '"-leading-dash"'),
            ("spaced vm name", '"spaced vm name"'),
            ("ctrl\x1bname", '"ctrl\\u001bname"'),
            ("nl\nname", '"nl\\nname"'),
        ):
            vm_dir = tmp_path / f"vm_{abs(hash(bad_reg_name))}"
            vm_dir.mkdir(parents=True, exist_ok=True)
            (reims_cfg / "vms.toml").write_text(
                f"[[vm]]\nname = {toml_escaped}\ndir = {_toml_str(vm_dir)}\n",
                encoding="utf-8",
            )
            (vm_dir / "vm.toml").write_text(
                'profile = "vmapple-arm64"\ncpus = 8\n[network]\nenabled = false\n',
                encoding="utf-8",
            )
            collected = _collect_reims_vm_dirs()
            reg_map = {p: n for p, n in collected}
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in bad_reg_name):
                assert reg_map[vm_dir.resolve()] is None
            with patch("simbox.doctor.platform.machine", return_value="x86_64"):
                res_bad = _check_arm64_tcg(paths)
            assert res_bad.severity is Severity.WARN
            assert "Set cpus = 4 in the VM's vm.toml" in res_bad.fix_hint
            assert "simbox vm optimize" not in res_bad.fix_hint
            assert "\x1b" not in res_bad.summary and "\n" not in res_bad.summary
            assert "\x1b" not in res_bad.fix_hint and "\n" not in res_bad.fix_hint

        # 3. RuntimeError during Path.resolve() (Python 3.12 symlink loop) is caught cleanly
        #    in _collect_reims_vm_dirs() and _check_vm_storage().
        loop_vm = tmp_path / "loop_vm_dir"
        loop_vm.mkdir()
        loop_disk = loop_vm / "disk.img"
        loop_disk.write_bytes(b"disk")
        (loop_vm / "vm.toml").write_text(
            'name = "loopvm"\nprofile = "vmapple-arm64"\ndisk = "disk.img"\n',
            encoding="utf-8",
        )
        (reims_cfg / "vms.toml").write_text(
            f'[[vm]]\nname = "loopvm"\ndir = {_toml_str(loop_vm)}\n',
            encoding="utf-8",
        )
        real_resolve = Path.resolve

        def fail_dir_resolve(self: Path, strict: bool = False) -> Path:
            if self == loop_vm:
                raise RuntimeError("Symlink loop")
            return real_resolve(self, strict=strict)

        with patch.object(Path, "resolve", fail_dir_resolve):
            assert all(p != loop_vm for p, _ in _collect_reims_vm_dirs())

        fake_mounts = tmp_path / "mounts_loop"
        fake_mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n", encoding="utf-8"
        )
        monkeypatch.setattr("simbox.doctor._PROC_MOUNTS", fake_mounts)

        def fail_disk_resolve(self: Path, strict: bool = False) -> Path:
            if self.name == "disk.img":
                raise RuntimeError("Symlink loop")
            return real_resolve(self, strict=strict)

        with patch.object(Path, "resolve", fail_disk_resolve):
            res_storage = _check_vm_storage()
        assert res_storage.severity is Severity.OK

    def test_wave3_round4_display_labels_malformed_settings_unverified_tb_and_tilde_cwd(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.doctor import _check_arm64_tcg, _check_vm_storage
        from simbox.engine.status import _hash_regular_file_sha256
        from simbox.paths import reims_config_dir, reims_data_dir

        paths = SimboxPaths(home=tmp_path / "simbox_r4")
        reims_data = tmp_path / "reims_r4_data"
        reims_cfg = tmp_path / "reims_r4_cfg"
        reims_cfg.mkdir(parents=True)
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", str(reims_cfg))

        # 1. Embedded newline / ANSI control chars in vm.toml name render on ONE line in both
        #    _check_arm64_tcg and _check_vm_storage while keeping reg_name intact for hints.
        ctrl_vm = tmp_path / "ctrl_label_vm"
        ctrl_vm.mkdir()
        (ctrl_vm / "disk.img").write_bytes(b"disk")
        (ctrl_vm / "vm.toml").write_text(
            'name = "mac\\nos27\\u001b[31m"\nprofile = "vmapple-arm64"\ncpus = 8\n'
            'disk = "disk.img"\n[network]\nenabled = false\n',
            encoding="utf-8",
        )
        (reims_cfg / "vms.toml").write_text(
            f'[[vm]]\nname = "clean-reg-27"\ndir = {_toml_str(ctrl_vm)}\n',
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_ctrl = _check_arm64_tcg(paths)
        assert res_ctrl.severity is Severity.WARN
        assert "\n" not in res_ctrl.summary
        assert "\r" not in res_ctrl.summary
        assert "\x1b" not in res_ctrl.summary
        assert "mac\\nos27\\x1b[31m" in res_ctrl.summary
        assert "simbox vm optimize clean-reg-27 --cpus 4" in res_ctrl.fix_hint
        assert "\n" not in res_ctrl.fix_hint
        assert "\x1b" not in res_ctrl.fix_hint

        mounts = tmp_path / "mounts_r4"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n", encoding="utf-8"
        )
        monkeypatch.setattr("simbox.doctor._PROC_MOUNTS", mounts)
        with patch("simbox.doctor.detect_btrfs_nocomp", return_value=False):
            res_storage_ctrl = _check_vm_storage()
        assert res_storage_ctrl.severity is Severity.WARN
        assert "\n" not in res_storage_ctrl.summary
        assert "\x1b" not in res_storage_ctrl.summary
        assert "mac\\nos27\\x1b[31m" in res_storage_ctrl.summary

        # 2. Malformed cpus / network / network.enabled settings MUST NOT report healthy OK;
        #    omitted defaults remain healthy OK.
        (ctrl_vm / "vm.toml").write_text(
            'name = "badtypes"\nprofile = "vmapple-arm64"\ncpus = true\n'
            '[network]\nenabled = "false"\n',
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_badtypes = _check_arm64_tcg(paths)
        assert res_badtypes.severity is Severity.WARN
        assert "malformed cpus setting" in res_badtypes.summary
        assert "malformed network.enabled setting" in res_badtypes.summary
        assert "healthy" not in res_badtypes.summary

        (ctrl_vm / "vm.toml").write_text(
            'name = "badnet"\nprofile = "vmapple-arm64"\ncpus = 4\nnetwork = "yes"\n',
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_badnet = _check_arm64_tcg(paths)
        assert res_badnet.severity is Severity.WARN
        assert "malformed [network] table" in res_badnet.summary

        # Missing cpus MUST warn (reims-ctl VmConfig requires cpus with no default)
        (ctrl_vm / "vm.toml").write_text(
            'name = "missing-cpus"\nprofile = "vmapple-arm64"\n',
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_missing_cpus = _check_arm64_tcg(paths)
        assert res_missing_cpus.severity is Severity.WARN
        assert "missing cpus setting on missing-cpus" in res_missing_cpus.summary
        assert "healthy" not in res_missing_cpus.summary
        assert "Set cpus = 4 in the VM's vm.toml" in res_missing_cpus.fix_hint

        # Valid explicit cpus with omitted [network] table defaults to enabled -> healthy OK
        (ctrl_vm / "vm.toml").write_text(
            'name = "defaults-ok"\nprofile = "vmapple-arm64"\ncpus = 4\n',
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_defaults = _check_arm64_tcg(paths)
        assert res_defaults.severity is Severity.OK
        assert "healthy" in res_defaults.summary

        # Valid [network] table with omitted enabled defaults to enabled
        (ctrl_vm / "vm.toml").write_text(
            'name = "net-default-ok"\nprofile = "vmapple-arm64"\ncpus = 4\n'
            "[network]\nssh_port = 2222\n",
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_net_default = _check_arm64_tcg(paths)
        assert res_net_default.severity is Severity.OK

        # 3. Unverified QEMU digest withholds stale tb-size=2048 in doctor even when
        #    reims-ctl digest matches.
        fake_home = tmp_path / "home_r4_doc"
        fake_xdg = tmp_path / "xdg_r4_doc"
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("XDG_DATA_HOME", str(fake_xdg))
        ctl_bin = fake_home / ".cargo" / "bin" / "reims-ctl"
        ctl_bin.parent.mkdir(parents=True, exist_ok=True)
        ctl_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        ctl_bin.chmod(0o755)
        ctl_hash = _hash_regular_file_sha256(ctl_bin)
        assert ctl_hash is not None

        qemu_arm = reims_data / "qemu" / "current" / "bin" / "qemu-system-aarch64"
        qemu_arm.parent.mkdir(parents=True, exist_ok=True)
        qemu_arm.write_text("#!/bin/sh\n# different-qemu\nexit 0\n", encoding="utf-8")
        qemu_arm.chmod(0o755)

        paths.engine_dir.mkdir(parents=True, exist_ok=True)
        (paths.engine_dir / "source-manifest.json").write_text(
            json.dumps(
                {
                    "source": "source",
                    "tcg_tb_size_mb": 2048,
                    "binary_sha256": {
                        "reims_ctl": ctl_hash,
                        "qemu_aarch64": "0" * 64,
                    },
                }
            ),
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_unverified_tb = _check_arm64_tcg(paths)
        assert res_unverified_tb.severity is Severity.OK
        assert "tb-size=2048" not in res_unverified_tb.summary

        # 4. Failed ~nonexistent_user expansion in REIMS_CTL_CONFIG_DIR / REIMS_CTL_DATA_DIR
        #    MUST raise ValueError and NEVER read either CWD-relative OR default XDG paths!
        cwd_trap = tmp_path / "cwd_trap"
        cwd_trap.mkdir()
        bogus_cfg = cwd_trap / "~simbox_nonexistent_user_999999" / "config"
        bogus_cfg.mkdir(parents=True)
        bogus_vm = tmp_path / "bogus_cwd_vm"
        bogus_vm.mkdir()
        (bogus_vm / "vm.toml").write_text(
            'name = "cwd-trap-vm"\nprofile = "vmapple-arm64"\ncpus = 8\n'
            "[network]\nenabled = false\n",
            encoding="utf-8",
        )
        (bogus_cfg / "vms.toml").write_text(
            f'[[vm]]\nname = "cwd-trap-vm"\ndir = {_toml_str(bogus_vm)}\n',
            encoding="utf-8",
        )
        bogus_data = cwd_trap / "~simbox_nonexistent_user_999999" / "data"
        (bogus_data / "vms" / "cwd-data-vm").mkdir(parents=True)
        (bogus_data / "vms" / "cwd-data-vm" / "vm.toml").write_text(
            'name = "cwd-data-vm"\nprofile = "vmapple-arm64"\ncpus = 8\n',
            encoding="utf-8",
        )
        clean_xdg_cfg = tmp_path / "clean_xdg_cfg"
        clean_xdg_data = tmp_path / "clean_xdg_data"
        # Also populate default XDG registry/data to verify invalid explicit overrides do NOT
        # silently substitute XDG defaults.
        (clean_xdg_cfg / "reims-ctl").mkdir(parents=True)
        (clean_xdg_cfg / "reims-ctl" / "vms.toml").write_text(
            f'[[vm]]\nname = "xdg-default-vm"\ndir = {_toml_str(bogus_vm)}\n',
            encoding="utf-8",
        )
        (clean_xdg_data / "reims-ctl" / "vms" / "xdg-data-vm").mkdir(parents=True)
        (clean_xdg_data / "reims-ctl" / "vms" / "xdg-data-vm" / "vm.toml").write_text(
            'name = "xdg-data-vm"\nprofile = "vmapple-arm64"\ncpus = 8\n',
            encoding="utf-8",
        )
        monkeypatch.chdir(cwd_trap)
        monkeypatch.setenv("XDG_CONFIG_HOME", str(clean_xdg_cfg))
        monkeypatch.setenv("XDG_DATA_HOME", str(clean_xdg_data))
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", "~simbox_nonexistent_user_999999/config")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", "~simbox_nonexistent_user_999999/data")

        with pytest.raises(ValueError, match="REIMS_CTL_CONFIG_DIR"):
            reims_config_dir()
        with pytest.raises(ValueError, match="REIMS_CTL_DATA_DIR"):
            reims_data_dir()
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_no_cwd = _check_arm64_tcg(paths)
        assert res_no_cwd.severity is Severity.WARN
        assert "REIMS_CTL_CONFIG_DIR" in res_no_cwd.summary
        assert "REIMS_CTL_DATA_DIR" in res_no_cwd.summary
        for forbidden_vm in ("cwd-trap-vm", "cwd-data-vm", "xdg-default-vm", "xdg-data-vm"):
            assert forbidden_vm not in res_no_cwd.summary

    def test_wave3_round4_extra_c1_unicode_escapes_home_failure_and_hint_dedup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.doctor import _check_arm64_tcg, _check_vm_storage, _collect_reims_vm_dirs

        paths = SimboxPaths(home=tmp_path / "simbox_r4e")
        reims_data = tmp_path / "reims_r4e_data"
        reims_cfg = tmp_path / "reims_r4e_cfg"
        reims_cfg.mkdir(parents=True)
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", str(reims_cfg))

        # 1. C1 control chars (\x9b31m, \x85) and Unicode line breaks (\u2028, \u2029) are escaped
        #    while printable non-ASCII labels (CJK) remain intact and output stays single-line.
        c1_vm = tmp_path / "c1_label_vm"
        c1_vm.mkdir()
        (c1_vm / "disk.img").write_bytes(b"disk")
        (c1_vm / "vm.toml").write_text(
            'name = "東京\\u009b31m\\u0085a\\u2028b\\u2029c"\n'
            'profile = "vmapple-arm64"\ncpus = 8\ndisk = "disk.img"\n'
            "[network]\nenabled = false\n",
            encoding="utf-8",
        )
        (reims_cfg / "vms.toml").write_text(
            f'[[vm]]\nname = "c1-reg"\ndir = {_toml_str(c1_vm)}\n',
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_c1 = _check_arm64_tcg(paths)
        assert res_c1.severity is Severity.WARN
        assert len(res_c1.summary.splitlines()) == 1
        assert len(res_c1.detail.splitlines()) == 1
        assert "東京\\x9b31m\\x85a\\u2028b\\u2029c" in res_c1.summary
        assert "\x9b" not in res_c1.summary
        assert "\x85" not in res_c1.summary
        assert "\u2028" not in res_c1.summary
        assert "\u2029" not in res_c1.summary

        mounts = tmp_path / "mounts_r4e"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n", encoding="utf-8"
        )
        monkeypatch.setattr("simbox.doctor._PROC_MOUNTS", mounts)
        with patch("simbox.doctor.detect_btrfs_nocomp", return_value=None):
            res_c1_storage = _check_vm_storage()
        assert res_c1_storage.severity is Severity.WARN
        assert len(res_c1_storage.summary.splitlines()) == 1
        assert len(res_c1_storage.detail.splitlines()) == 1
        assert "東京\\x9b31m\\x85a\\u2028b\\u2029c" in res_c1_storage.detail

        # 2. Mixed valid-type broken VM + malformed VM emits BOTH distinct hints without duplicates,
        #    and distinguishes malformed [network] table from malformed network.enabled setting.
        fake_home = tmp_path / "home_r4e"
        monkeypatch.setenv("HOME", str(fake_home))
        ctl_bin = fake_home / ".cargo" / "bin" / "reims-ctl"
        ctl_bin.parent.mkdir(parents=True, exist_ok=True)
        ctl_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        ctl_bin.chmod(0o755)

        vm_valid_broken = tmp_path / "vm_valid_broken"
        vm_valid_broken.mkdir()
        (vm_valid_broken / "vm.toml").write_text(
            'name = "broken-ok"\nprofile = "vmapple-arm64"\ncpus = 8\n[network]\nenabled = false\n',
            encoding="utf-8",
        )
        vm_malformed = tmp_path / "vm_malformed"
        vm_malformed.mkdir()
        (vm_malformed / "vm.toml").write_text(
            'name = "broken-bad"\nprofile = "vmapple-arm64"\ncpus = "four"\nnetwork = "yes"\n',
            encoding="utf-8",
        )
        vm_malformed_en = tmp_path / "vm_malformed_en"
        vm_malformed_en.mkdir()
        (vm_malformed_en / "vm.toml").write_text(
            'name = "broken-en"\nprofile = "vmapple-arm64"\ncpus = 4\n'
            '[network]\nenabled = "true"\n',
            encoding="utf-8",
        )
        (reims_cfg / "vms.toml").write_text(
            f'[[vm]]\nname = "broken-ok"\ndir = {_toml_str(vm_valid_broken)}\n'
            f'[[vm]]\nname = "broken-bad"\ndir = {_toml_str(vm_malformed)}\n'
            f'[[vm]]\nname = "broken-en"\ndir = {_toml_str(vm_malformed_en)}\n',
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_mixed = _check_arm64_tcg(paths)
        assert res_mixed.severity is Severity.WARN
        assert "malformed [network] table on broken-bad" in res_mixed.summary
        assert "malformed network.enabled setting on broken-en" in res_mixed.summary
        import shlex

        expected_mixed_hints = [
            f"Run `{shlex.quote(str(ctl_bin))} set broken-ok --network true` "
            "or set [network] enabled = true in vm.toml",
            "Set [network] enabled = true in the VM's vm.toml",
            "Run `simbox vm optimize broken-ok --cpus 4` or set cpus = 4 in vm.toml",
            "Set cpus = 4 in the VM's vm.toml",
        ]
        assert res_mixed.fix_hint == "; ".join(expected_mixed_hints)
        for expected_hint in expected_mixed_hints:
            assert res_mixed.fix_hint.count(expected_hint) == 1

        # Unregistered broken VMs sharing generic hints deduplicate cleanly.
        (reims_cfg / "vms.toml").write_text("", encoding="utf-8")
        unreg_root = reims_data / "vms"
        (unreg_root / "unreg_ok").mkdir(parents=True)
        (unreg_root / "unreg_ok" / "vm.toml").write_text(
            'name = "unreg-ok"\nprofile = "vmapple-arm64"\ncpus = 8\n[network]\nenabled = false\n',
            encoding="utf-8",
        )
        (unreg_root / "unreg_bad").mkdir(parents=True)
        (unreg_root / "unreg_bad" / "vm.toml").write_text(
            'name = "unreg-bad"\nprofile = "vmapple-arm64"\ncpus = "four"\nnetwork = "yes"\n',
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_dedup = _check_arm64_tcg(paths)
        assert res_dedup.severity is Severity.WARN
        expected_dedup_hints = [
            "Set [network] enabled = true in the VM's vm.toml",
            "Set cpus = 4 in the VM's vm.toml",
        ]
        assert res_dedup.fix_hint == "; ".join(expected_dedup_hints)
        for expected_hint in expected_dedup_hints:
            assert res_dedup.fix_hint.count(expected_hint) == 1

        # 3. REIMS_CTL_CONFIG_DIR=~missing with unset XDG_CONFIG_HOME/XDG_DATA_HOME/HOME and
        #    Path.home() raising RuntimeError must NOT crash doctor.
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", "~simbox_nonexistent_user_999999/config")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", "~simbox_nonexistent_user_999999/data")
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        monkeypatch.delenv("XDG_DATA_HOME", raising=False)
        monkeypatch.delenv("HOME", raising=False)
        with (
            patch("simbox.paths.Path.home", side_effect=RuntimeError("no home")),
            patch("simbox.doctor.platform.machine", return_value="x86_64"),
        ):
            assert _collect_reims_vm_dirs() == []
            res_no_home = _check_arm64_tcg(paths)
            res_storage_no_home = _check_vm_storage()
        assert res_no_home.severity is Severity.WARN
        assert "REIMS_CTL_CONFIG_DIR" in res_no_home.summary
        assert "REIMS_CTL_DATA_DIR" in res_no_home.summary
        assert res_storage_no_home.severity is Severity.WARN
        assert "REIMS_CTL_CONFIG_DIR" in res_storage_no_home.summary
        assert "REIMS_CTL_DATA_DIR" in res_storage_no_home.summary

    def test_wave3_round5_recursion_storage_reg_name_missing_cpus_invalid_net_and_runtime_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import shlex

        from simbox.doctor import _check_arm64_tcg, _check_vm_storage, _collect_reims_vm_dirs
        from simbox.errors import VmError
        from simbox.optimize.toml_config import (
            _classify_toml_table_header,
            update_vm_toml_cpu_flags,
        )
        from simbox.paths import is_generic_system_root

        paths = SimboxPaths(home=tmp_path / "simbox_r5")
        reims_data = tmp_path / "reims_r5_data"
        reims_cfg = tmp_path / "reims_r5_cfg"
        reims_cfg.mkdir(parents=True)
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", str(reims_cfg))

        # 1. Finding 1: RecursionError from deeply nested TOML in vms.toml and vm.toml is caught;
        #    healthy sibling VMs are still discovered and reported, and optimize.py handles it too.
        deeply_nested_toml = "a = " + ("[" * 2000) + ("]" * 2000) + "\n"
        (reims_cfg / "vms.toml").write_text(deeply_nested_toml, encoding="utf-8")

        broken_nested_vm = reims_data / "vms" / "nested_broken"
        broken_nested_vm.mkdir(parents=True)
        (broken_nested_vm / "disk.img").write_bytes(b"raw")
        (broken_nested_vm / "vm.toml").write_text(deeply_nested_toml, encoding="utf-8")

        healthy_sibling = reims_data / "vms" / "healthy_sibling"
        healthy_sibling.mkdir(parents=True)
        (healthy_sibling / "disk.img").write_bytes(b"raw")
        (healthy_sibling / "vm.toml").write_text(
            'name = "healthy-sibling"\nprofile = "vmapple-arm64"\ncpus = 4\n'
            'disk = "disk.img"\n[network]\nenabled = true\n',
            encoding="utf-8",
        )

        real_tomllib_loads = tomllib.loads

        def _loads_with_targeted_recursion(text: str, *args: object, **kwargs: object) -> object:
            if text == deeply_nested_toml:
                raise RecursionError("simulated nested TOML recursion limit")
            return real_tomllib_loads(text, *args, **kwargs)  # type: ignore[arg-type]

        with patch("simbox.doctor.tomllib.loads", side_effect=_loads_with_targeted_recursion):
            collected = _collect_reims_vm_dirs()
        collected_dirs = [p for p, _ in collected]
        assert healthy_sibling.resolve() in collected_dirs

        mounts = tmp_path / "mounts_r5"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n", encoding="utf-8"
        )
        monkeypatch.setattr("simbox.doctor._PROC_MOUNTS", mounts)
        with (
            patch("simbox.doctor.tomllib.loads", side_effect=_loads_with_targeted_recursion),
            patch("simbox.doctor.detect_btrfs_nocomp", return_value=True),
        ):
            res_storage_rec = _check_vm_storage()
        assert res_storage_rec.severity is Severity.WARN
        assert (
            "Confirmed compression=none on 1 btrfs VM disk(s), but VM discovery was incomplete"
            in res_storage_rec.summary
        )
        assert "vms.toml" in res_storage_rec.detail

        with (
            patch("simbox.doctor.tomllib.loads", side_effect=_loads_with_targeted_recursion),
            patch("simbox.doctor.platform.machine", return_value="x86_64"),
        ):
            res_arm_rec = _check_arm64_tcg(paths)
        assert res_arm_rec.severity is Severity.WARN
        assert (
            "1 discovered arm64 vmapple VM(s) healthy, but VM discovery was incomplete"
            in res_arm_rec.summary
        )
        assert "vms.toml" in res_arm_rec.detail

        # Removing the unreadable/deeply-nested vms.toml while keeping broken_nested_vm/vm.toml
        # MUST still report WARN (incomplete discovery) for the unreadable sibling vm.toml while
        # continuing to inspect and report the healthy sibling. Raise RecursionError explicitly
        # for the failing sibling so all assertions stay independent of sys.getrecursionlimit().
        (reims_cfg / "vms.toml").unlink()

        with (
            patch("simbox.doctor.tomllib.loads", side_effect=_loads_with_targeted_recursion),
            patch("simbox.doctor.detect_btrfs_nocomp", return_value=True),
        ):
            res_storage_rec_partial = _check_vm_storage()
        assert res_storage_rec_partial.severity is Severity.WARN
        assert (
            "Confirmed compression=none on 1 btrfs VM disk(s), but VM discovery was incomplete"
            in res_storage_rec_partial.summary
        )
        assert "nested_broken" in res_storage_rec_partial.detail
        assert "vm.toml" in res_storage_rec_partial.detail

        with (
            patch("simbox.doctor.tomllib.loads", side_effect=_loads_with_targeted_recursion),
            patch("simbox.doctor.platform.machine", return_value="x86_64"),
        ):
            res_arm_rec_partial = _check_arm64_tcg(paths)
        assert res_arm_rec_partial.severity is Severity.WARN
        assert (
            "1 discovered arm64 vmapple VM(s) healthy, but VM discovery was incomplete"
            in res_arm_rec_partial.summary
        )
        assert "nested_broken" in res_arm_rec_partial.detail
        assert "vm.toml" in res_arm_rec_partial.detail

        # optimize.py parity for RecursionError (mock tomllib.loads for Python 3.12 compatibility)
        with patch("tomllib.loads", side_effect=RecursionError):
            assert _classify_toml_table_header("[" + "a." * 2000 + "b]") == (False, None)
        with (
            patch("tomllib.loads", side_effect=_loads_with_targeted_recursion),
            pytest.raises(VmError, match="Failed to read or parse"),
        ):
            update_vm_toml_cpu_flags(broken_nested_vm, ["+fsrm"])

        # 2. Finding 2: _check_vm_storage uses vm.toml display name in summary/detail,
        #    validated unchanged reg_name in `simbox vm optimize`, and manual guidance otherwise.
        (broken_nested_vm / "vm.toml").unlink()
        (healthy_sibling / "vm.toml").unlink()

        alias_vm = tmp_path / "alias_vm_dir"
        alias_vm.mkdir()
        (alias_vm / "disk.img").write_bytes(b"raw")
        (alias_vm / "vm.toml").write_text(
            'name = "vm-b"\nprofile = "vmapple-arm64"\ncpus = 4\ndisk = "disk.img"\n',
            encoding="utf-8",
        )
        (reims_cfg / "vms.toml").write_text(
            f'[[vm]]\nname = "vm-a"\ndir = {_toml_str(alias_vm)}\n',
            encoding="utf-8",
        )
        with patch("simbox.doctor.detect_btrfs_nocomp", return_value=False):
            res_alias_opt = _check_vm_storage()
        assert res_alias_opt.severity is Severity.WARN
        assert "vm-b" in res_alias_opt.summary
        assert res_alias_opt.fix_hint == "simbox vm optimize vm-a"
        assert "vm-b" not in res_alias_opt.fix_hint

        with patch("simbox.doctor.detect_btrfs_nocomp", return_value=None):
            res_alias_unv = _check_vm_storage()
        assert res_alias_unv.severity is Severity.WARN
        assert "vm-b" in res_alias_unv.detail
        assert res_alias_unv.fix_hint == "simbox vm optimize vm-a"
        assert "vm-b" not in res_alias_unv.fix_hint

        # Invalid/spaced/missing reg_name falls back to manual guidance (never targets vm-b)
        for bad_reg in ('"-bad-reg"', '" vm-a "', '""'):
            (reims_cfg / "vms.toml").write_text(
                f"[[vm]]\nname = {bad_reg}\ndir = {_toml_str(alias_vm)}\n",
                encoding="utf-8",
            )
            with patch("simbox.doctor.detect_btrfs_nocomp", return_value=False):
                res_bad_reg = _check_vm_storage()
            assert res_bad_reg.severity is Severity.WARN
            assert "vm-b" in res_bad_reg.summary
            assert "simbox vm optimize vm-b" not in res_bad_reg.fix_hint
            assert "simbox vm optimize vm-a" not in res_bad_reg.fix_hint
            assert "btrfs property set" in res_bad_reg.fix_hint

        # 3. Finding 3 & Finding 4: Missing/invalid/malformed cpus + network.enabled=false MUST NOT
        #    emit `reims-ctl set`, while valid cpus=8 + network.enabled=false keeps `reims-ctl set`.
        fake_home = tmp_path / "home_r5"
        monkeypatch.setenv("HOME", str(fake_home))
        ctl_bin = fake_home / ".cargo" / "bin" / "reims-ctl"
        ctl_bin.parent.mkdir(parents=True, exist_ok=True)
        ctl_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        ctl_bin.chmod(0o755)

        (reims_cfg / "vms.toml").write_text(
            f'[[vm]]\nname = "vm-a"\ndir = {_toml_str(alias_vm)}\n',
            encoding="utf-8",
        )
        expected_ctl = shlex.quote(str(ctl_bin))

        for bad_cpus_toml in (
            "cpus = -1\n",
            "cpus = 0\n",
            "cpus = true\n",
            'cpus = "4"\n',
            "",
        ):
            (alias_vm / "vm.toml").write_text(
                f'name = "vm-b"\nprofile = "vmapple-arm64"\n{bad_cpus_toml}'
                "[network]\nenabled = false\n",
                encoding="utf-8",
            )
            with patch("simbox.doctor.platform.machine", return_value="x86_64"):
                res_bad_net = _check_arm64_tcg(paths)
            assert res_bad_net.severity is Severity.WARN
            assert "network.enabled=false on vm-b" in res_bad_net.summary
            assert f"{expected_ctl} set" not in res_bad_net.fix_hint
            assert (
                "Fix invalid/missing fields and set [network] enabled = true in the VM's vm.toml"
                in res_bad_net.fix_hint
            )

        # Valid cpus=8 + network.enabled=false preserves `reims-ctl set vm-a --network true`
        (alias_vm / "vm.toml").write_text(
            'name = "vm-b"\nprofile = "vmapple-arm64"\ncpus = 8\n[network]\nenabled = false\n',
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_high_net = _check_arm64_tcg(paths)
        assert res_high_net.severity is Severity.WARN
        assert f"{expected_ctl} set vm-a --network true" in res_high_net.fix_hint
        assert "simbox vm optimize vm-a --cpus 4" in res_high_net.fix_hint

        # 4. Finding 5: RuntimeError at get_engine_status in run_doctor() and in
        #    is_generic_system_root() is handled cleanly without retrying discovery.
        with patch.object(Path, "resolve", side_effect=RuntimeError("Symlink loop")):
            assert is_generic_system_root(tmp_path / "loop_root") is False

        fake_kvm = tmp_path / "dev_kvm_r5"
        fake_udmabuf = tmp_path / "dev_udmabuf_r5"
        fake_meminfo = tmp_path / "proc_meminfo_r5"
        fake_kvm.write_text("", encoding="utf-8")
        fake_udmabuf.write_text("", encoding="utf-8")
        fake_meminfo.write_text(
            "MemTotal:       16777216 kB\nSwapTotal:       8388608 kB\n", encoding="utf-8"
        )
        monkeypatch.setattr("simbox.doctor._DEV_KVM", fake_kvm)
        monkeypatch.setattr("simbox.doctor._DEV_UDMABUF", fake_udmabuf)
        monkeypatch.setattr("simbox.doctor._PROC_MEMINFO", fake_meminfo)
        disk_ok = type("Usage", (), {"total": 500 * 1024**3, "used": 0, "free": 250 * 1024**3})()

        with (
            patch("simbox.doctor.platform.release", return_value="7.2.15-4-omarchy"),
            patch("simbox.doctor.platform.machine", return_value="x86_64"),
            patch("simbox.doctor.os.cpu_count", return_value=8),
            patch("simbox.doctor.shutil.disk_usage", return_value=disk_ok),
            patch(
                "simbox.doctor._check_vulkan",
                return_value=(
                    CheckResult(name="vulkan", severity=Severity.OK, summary="mocked vulkan ok"),
                    ({"id": "GPU0", "device_name": "Mock GPU"},),
                ),
            ),
            patch(
                "simbox.doctor._check_host_libs",
                return_value=CheckResult(
                    name="shared_libs", severity=Severity.OK, summary="mocked libs ok"
                ),
            ),
            patch("simbox.doctor.get_engine_status", side_effect=RuntimeError("Symlink loop")),
            patch("simbox.doctor.find_reims_ctl") as mock_find_ctl,
            patch("simbox.doctor.find_qemu_binary") as mock_find_qemu,
            patch("simbox.doctor.find_engine_tool") as mock_find_tool,
        ):
            report_rt = run_doctor(paths)

        mock_find_ctl.assert_not_called()
        mock_find_qemu.assert_not_called()
        mock_find_tool.assert_not_called()
        eng_chk = next(c for c in report_rt.checks if c.name == "engine")
        assert eng_chk.severity is Severity.WARN
        arm_chk = next(c for c in report_rt.checks if c.name == "arm64_tcg")
        assert arm_chk.severity is Severity.WARN
        assert "reims-ctl set" not in arm_chk.fix_hint

    def test_wave3_round6_discovery_errors_and_ssh_port_manual_fallback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import shlex

        from simbox.doctor import (
            _check_arm64_tcg,
            _check_vm_storage,
            _collect_reims_vm_dirs,
        )

        paths = SimboxPaths(home=tmp_path / "simbox_r6")
        valid_cfg = tmp_path / "reims_r6_cfg"
        valid_data = tmp_path / "reims_r6_data"
        valid_cfg.mkdir(parents=True)
        valid_data.mkdir(parents=True)
        mounts = tmp_path / "mounts_r6"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n",
            encoding="utf-8",
        )
        monkeypatch.setattr("simbox.doctor._PROC_MOUNTS", mounts)

        # 1. Valid empty config/data dirs cleanly return Severity.OK (no VMs configured).
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", str(valid_cfg))
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(valid_data))
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_empty_arm = _check_arm64_tcg(paths)
            res_empty_storage = _check_vm_storage()
        assert res_empty_arm.severity is Severity.OK
        assert res_empty_arm.summary == "No arm64 vmapple VMs configured"
        assert res_empty_storage.severity is Severity.OK
        assert res_empty_storage.summary == "No reims-ctl VM disks found yet"

        # 2. Both overrides invalid -> Severity.WARN naming BOTH env vars (never OK).
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", "~simbox_nonexistent_r6_cfg/cfg")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", "~simbox_nonexistent_r6_data/data")
        disc_errs: list[str] = []
        assert _collect_reims_vm_dirs(errors=disc_errs) == []
        assert any("REIMS_CTL_CONFIG_DIR" in e for e in disc_errs)
        assert any("REIMS_CTL_DATA_DIR" in e for e in disc_errs)
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_both_arm = _check_arm64_tcg(paths)
            res_both_storage = _check_vm_storage()
        assert res_both_arm.severity is Severity.WARN
        assert "REIMS_CTL_CONFIG_DIR" in res_both_arm.summary
        assert "REIMS_CTL_DATA_DIR" in res_both_arm.summary
        assert "No arm64 vmapple VMs configured" not in res_both_arm.summary
        assert res_both_storage.severity is Severity.WARN
        assert "REIMS_CTL_CONFIG_DIR" in res_both_storage.summary
        assert "REIMS_CTL_DATA_DIR" in res_both_storage.summary

        # 3. Single invalid override alongside an empty valid dir -> Severity.WARN naming only it.
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", "~simbox_nonexistent_r6_cfg/cfg")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(valid_data))
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_one_arm = _check_arm64_tcg(paths)
            res_one_storage = _check_vm_storage()
        assert res_one_arm.severity is Severity.WARN
        assert "REIMS_CTL_CONFIG_DIR" in res_one_arm.summary
        assert "REIMS_CTL_DATA_DIR" not in res_one_arm.summary
        assert res_one_storage.severity is Severity.WARN
        assert "REIMS_CTL_CONFIG_DIR" in res_one_storage.summary
        assert "REIMS_CTL_DATA_DIR" not in res_one_storage.summary

        # 4. Single invalid override alongside a healthy discovered VM -> Severity.WARN noting
        #    incomplete inventory (never silently OK).
        healthy_vm = valid_data / "vms" / "healthy27"
        healthy_vm.mkdir(parents=True)
        (healthy_vm / "disk.img").write_bytes(b"raw")
        (healthy_vm / "vm.toml").write_text(
            'name = "healthy27"\nprofile = "vmapple-arm64"\ncpus = 4\n'
            'disk = "disk.img"\n[network]\nenabled = true\nssh_port = 2222\n',
            encoding="utf-8",
        )
        with (
            patch("simbox.doctor.platform.machine", return_value="x86_64"),
            patch("simbox.doctor.detect_btrfs_nocomp", return_value=True),
        ):
            res_partial_arm = _check_arm64_tcg(paths)
            res_partial_storage = _check_vm_storage()
        assert res_partial_arm.severity is Severity.WARN
        assert "REIMS_CTL_CONFIG_DIR" in res_partial_arm.detail
        assert "REIMS_CTL_CONFIG_DIR" in res_partial_arm.fix_hint
        assert res_partial_storage.severity is Severity.WARN
        assert "REIMS_CTL_CONFIG_DIR" in res_partial_storage.detail
        assert "REIMS_CTL_CONFIG_DIR" in res_partial_storage.fix_hint

        # 5. Finding 2: Invalid network.ssh_port suppresses `reims-ctl set` and
        #    `simbox vm optimize`, warns about malformed network.ssh_port, and valid vm.toml
        #    emits targeted commands WITH manual fallback guidance.
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", str(valid_cfg))
        fake_home = tmp_path / "home_r6"
        monkeypatch.setenv("HOME", str(fake_home))
        ctl_bin = fake_home / ".cargo" / "bin" / "reims-ctl"
        ctl_bin.parent.mkdir(parents=True, exist_ok=True)
        ctl_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        ctl_bin.chmod(0o755)
        expected_ctl = shlex.quote(str(ctl_bin))

        (valid_cfg / "vms.toml").write_text(
            f'[[vm]]\nname = "reg-r6"\ndir = {_toml_str(healthy_vm)}\n',
            encoding="utf-8",
        )

        # cpus=4, network.enabled=false, network.ssh_port=70000 (plus other invalid u16 values)
        for bad_port in ("70000", "-1", '"2222"', "true"):
            (healthy_vm / "vm.toml").write_text(
                'name = "healthy27"\nprofile = "vmapple-arm64"\ncpus = 4\n'
                f"[network]\nenabled = false\nssh_port = {bad_port}\n",
                encoding="utf-8",
            )
            with patch("simbox.doctor.platform.machine", return_value="x86_64"):
                res_bad_port = _check_arm64_tcg(paths)
            assert res_bad_port.severity is Severity.WARN
            assert "malformed network.ssh_port setting on healthy27" in res_bad_port.summary
            assert f"{expected_ctl} set" not in res_bad_port.fix_hint
            assert "network.ssh_port" in res_bad_port.fix_hint
            assert "vm.toml" in res_bad_port.fix_hint

        # cpus=8 + invalid network.ssh_port also suppresses `simbox vm optimize`
        (healthy_vm / "vm.toml").write_text(
            'name = "healthy27"\nprofile = "vmapple-arm64"\ncpus = 8\n'
            "[network]\nenabled = true\nssh_port = 70000\n",
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_bad_port_cpus = _check_arm64_tcg(paths)
        assert res_bad_port_cpus.severity is Severity.WARN
        assert "malformed network.ssh_port setting on healthy27" in res_bad_port_cpus.summary
        assert "simbox vm optimize" not in res_bad_port_cpus.fix_hint
        assert "Set cpus = 4 in the VM's vm.toml" in res_bad_port_cpus.fix_hint
        assert "network.ssh_port" in res_bad_port_cpus.fix_hint

        # Valid boundary ssh_port values (0, 2222, 65535) with cpus=4, network.enabled=true are OK
        for valid_port in (0, 2222, 65535):
            (healthy_vm / "vm.toml").write_text(
                'name = "healthy27"\nprofile = "vmapple-arm64"\ncpus = 4\n'
                f"[network]\nenabled = true\nssh_port = {valid_port}\n",
                encoding="utf-8",
            )
            with patch("simbox.doctor.platform.machine", return_value="x86_64"):
                res_ok_port = _check_arm64_tcg(paths)
            assert res_ok_port.severity is Severity.OK

        # Valid vm.toml with cpus=8 and network.enabled=false emits targeted CLI commands PLUS
        # inline manual vm.toml fallback guidance.
        (healthy_vm / "vm.toml").write_text(
            'name = "healthy27"\nprofile = "vmapple-arm64"\ncpus = 8\n'
            "[network]\nenabled = false\nssh_port = 2222\n",
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_valid_fallback = _check_arm64_tcg(paths)
        assert res_valid_fallback.severity is Severity.WARN
        assert (
            f"Run `{expected_ctl} set reg-r6 --network true` "
            "or set [network] enabled = true in vm.toml"
        ) in res_valid_fallback.fix_hint
        assert (
            "Run `simbox vm optimize reg-r6 --cpus 4` or set cpus = 4 in vm.toml"
            in res_valid_fallback.fix_hint
        )

    def test_wave3_round7_registry_vms_root_discovery_and_reims_max_save_cpus(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import errno
        import shlex

        from simbox.doctor import (
            _check_arm64_tcg,
            _check_vm_storage,
            _collect_reims_vm_dirs,
            _discovery_fix_hint,
        )

        paths = SimboxPaths(home=tmp_path / "simbox_r7")
        # Include REIMS_CTL_CONFIG_DIR as a directory-name substring to verify prefix matching.
        cfg_dir = tmp_path / "dir_REIMS_CTL_CONFIG_DIR_r7"
        data_dir = tmp_path / "data_r7"
        cfg_dir.mkdir(parents=True)
        data_dir.mkdir(parents=True)
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", str(cfg_dir))
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(data_dir))
        mounts = tmp_path / "mounts_r7"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n",
            encoding="utf-8",
        )
        monkeypatch.setattr("simbox.doctor._PROC_MOUNTS", mounts)

        # 1. Finding 1: Unreadable (PermissionError) or corrupted vms.toml with an empty data tree
        #    MUST report Severity.WARN (incomplete discovery), never Severity.OK, and must NOT
        #    falsely blame REIMS_CTL_CONFIG_DIR merely because the path contains that substring.
        reg_file = cfg_dir / "vms.toml"
        reg_file.write_text('[[vm]]\nname = "a"\ndir = "/tmp/a"\n', encoding="utf-8")

        def fail_perm(path: Path, max_bytes: int, *, follow_symlinks: bool = False) -> bytes:
            if path == reg_file:
                raise PermissionError(errno.EACCES, "Permission denied", str(path))
            raise FileNotFoundError(path)

        with (
            patch("simbox.doctor._read_bounded_regular_bytes", side_effect=fail_perm),
            patch("simbox.doctor.platform.machine", return_value="x86_64"),
        ):
            res_perm_arm = _check_arm64_tcg(paths)
            res_perm_storage = _check_vm_storage()
        assert res_perm_arm.severity is Severity.WARN
        assert "vms.toml" in res_perm_arm.summary
        assert "No arm64 vmapple VMs configured" not in res_perm_arm.summary
        assert "Fix or unset invalid REIMS_CTL_CONFIG_DIR" not in res_perm_arm.fix_hint
        assert "vms.toml validity" in res_perm_arm.fix_hint
        assert res_perm_storage.severity is Severity.WARN
        assert "vms.toml" in res_perm_storage.summary
        assert "No reims-ctl VM disks found yet" not in res_perm_storage.summary

        # Corrupted vms.toml with empty data tree -> Severity.WARN
        reg_file.write_text("[[vm]\nbroken = [\n", encoding="utf-8")
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_corrupt_arm = _check_arm64_tcg(paths)
            res_corrupt_storage = _check_vm_storage()
        assert res_corrupt_arm.severity is Severity.WARN
        assert "vms.toml" in res_corrupt_arm.summary
        assert res_corrupt_storage.severity is Severity.WARN
        assert "vms.toml" in res_corrupt_storage.summary

        # Non-regular vms.toml (directory) -> Severity.WARN
        reg_file.unlink()
        reg_file.mkdir()
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_dir_reg = _check_arm64_tcg(paths)
        assert res_dir_reg.severity is Severity.WARN
        assert "vms.toml" in res_dir_reg.summary
        reg_file.rmdir()

        # Prefix-only check in _discovery_fix_hint
        assert "REIMS_CTL_CONFIG_DIR" not in _discovery_fix_hint(
            ["reims-ctl registry (/tmp/REIMS_CTL_CONFIG_DIR/vms.toml): Permission denied"]
        )
        assert "Fix or unset invalid REIMS_CTL_CONFIG_DIR" in _discovery_fix_hint(
            ["Invalid REIMS_CTL_CONFIG_DIR override: '~missing'"]
        )
        assert "Fix or unset invalid REIMS_CTL_DATA_DIR" in _discovery_fix_hint(
            ["REIMS_CTL_DATA_DIR: Permission denied"]
        )

        # Readable VM in vms_root is STILL discovered even when vms.toml is corrupt
        reg_file.write_text("[[vm]\nbroken = [\n", encoding="utf-8")
        vm_in_data = data_dir / "vms" / "readable27"
        vm_in_data.mkdir(parents=True)
        (vm_in_data / "disk.img").write_bytes(b"raw")
        (vm_in_data / "vm.toml").write_text(
            'name = "readable27"\nprofile = "vmapple-arm64"\ncpus = 4\n'
            'disk = "disk.img"\n[network]\nenabled = true\n',
            encoding="utf-8",
        )
        with (
            patch("simbox.doctor.platform.machine", return_value="x86_64"),
            patch("simbox.doctor.detect_btrfs_nocomp", return_value=True),
        ):
            res_partial_arm = _check_arm64_tcg(paths)
            res_partial_storage = _check_vm_storage()
        assert res_partial_arm.severity is Severity.WARN
        assert "1 discovered arm64 vmapple VM(s) healthy" in res_partial_arm.summary
        assert "vms.toml" in res_partial_arm.detail
        assert res_partial_storage.severity is Severity.WARN
        assert "Confirmed compression=none on 1 btrfs VM disk(s)" in res_partial_storage.summary
        assert "vms.toml" in res_partial_storage.detail
        reg_file.unlink()

        # 2. Finding 2: Inaccessible vms_root (PermissionError where Python 3.14 Path.is_dir()
        #    returns False, and NotADirectoryError when vms_root is a file) MUST report
        #    Severity.WARN instead of Severity.OK.
        vms_root = data_dir / "vms"
        orig_is_dir = Path.is_dir
        orig_iterdir = Path.iterdir

        def fake_is_dir(self: Path) -> bool:
            if self == vms_root:
                return False
            return orig_is_dir(self)

        def fake_iterdir(self: Path) -> object:
            if self == vms_root:
                raise PermissionError(errno.EACCES, "Permission denied", str(self))
            return orig_iterdir(self)

        with (
            patch.object(Path, "is_dir", fake_is_dir),
            patch.object(Path, "iterdir", fake_iterdir),
            patch("simbox.doctor.platform.machine", return_value="x86_64"),
        ):
            disc_errs: list[str] = []
            assert _collect_reims_vm_dirs(errors=disc_errs) == []
            assert any("Permission denied" in err for err in disc_errs)
            res_vms_perm_arm = _check_arm64_tcg(paths)
            res_vms_perm_storage = _check_vm_storage()
        assert res_vms_perm_arm.severity is Severity.WARN
        assert "Permission denied" in res_vms_perm_arm.summary
        assert "No arm64 vmapple VMs configured" not in res_vms_perm_arm.summary
        assert res_vms_perm_storage.severity is Severity.WARN
        assert "Permission denied" in res_vms_perm_storage.summary

        # Non-directory regular file at <data_dir>/vms -> NotADirectoryError -> Severity.WARN
        file_data_dir = tmp_path / "file_data_r7"
        file_data_dir.mkdir()
        (file_data_dir / "vms").write_text("not a dir", encoding="utf-8")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(file_data_dir))
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_notdir_arm = _check_arm64_tcg(paths)
            res_notdir_storage = _check_vm_storage()
        assert res_notdir_arm.severity is Severity.WARN
        assert "No arm64 vmapple VMs configured" not in res_notdir_arm.summary
        assert res_notdir_storage.severity is Severity.WARN

        # 3. Finding 3 & Finding 4: Upstream Vm::save() cpus <= 256 limit suppresses
        #    `reims-ctl set <name> --network true` when cpus=257 (both arm64 and x86_64),
        #    while cpus=256 preserves it in clean backtick-separated format.
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(data_dir))
        fake_home = tmp_path / "home_r7"
        monkeypatch.setenv("HOME", str(fake_home))
        ctl_bin = fake_home / ".cargo" / "bin" / "reims-ctl"
        ctl_bin.parent.mkdir(parents=True, exist_ok=True)
        ctl_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        ctl_bin.chmod(0o755)
        expected_ctl = shlex.quote(str(ctl_bin))

        reg_file.write_text(
            f'[[vm]]\nname = "reg-r7"\ndir = {_toml_str(vm_in_data)}\n',
            encoding="utf-8",
        )
        (vm_in_data / "vm.toml").write_text(
            'name = "readable27"\nprofile = "vmapple-arm64"\ncpus = 257\n'
            "[network]\nenabled = false\nssh_port = 2222\n",
            encoding="utf-8",
        )

        # Native ARM64 host: cpus=257 + network.enabled=false -> no `reims-ctl set`, manual hint
        with patch("simbox.doctor.platform.machine", return_value="aarch64"):
            res_257_arm64 = _check_arm64_tcg(paths)
        assert res_257_arm64.severity is Severity.WARN
        assert "network.enabled=false on readable27" in res_257_arm64.summary
        assert f"{expected_ctl} set" not in res_257_arm64.fix_hint
        assert "cpus <= 256" in res_257_arm64.fix_hint
        assert "[network] enabled = true" in res_257_arm64.fix_hint

        # x86_64 host: cpus=257 + network.enabled=false -> no `reims-ctl set`, manual hint for
        # network+cpus AND copyable `simbox vm optimize reg-r7 --cpus 4` for high_cpu_vms!
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_257_x64 = _check_arm64_tcg(paths)
        assert res_257_x64.severity is Severity.WARN
        assert "network.enabled=false on readable27" in res_257_x64.summary
        assert "cpus > 4 on readable27 (257 vCPUs)" in res_257_x64.summary
        assert f"{expected_ctl} set" not in res_257_x64.fix_hint
        assert "256" in res_257_x64.fix_hint
        assert (
            "Run `simbox vm optimize reg-r7 --cpus 4` or set cpus = 4 in vm.toml"
            in res_257_x64.fix_hint
        )

        # Boundary cpus=256 + network.enabled=false -> `reims-ctl set` IS allowed in backticks
        (vm_in_data / "vm.toml").write_text(
            'name = "readable27"\nprofile = "vmapple-arm64"\ncpus = 256\n'
            "[network]\nenabled = false\nssh_port = 2222\n",
            encoding="utf-8",
        )
        expected_net_hint = (
            f"Run `{expected_ctl} set reg-r7 --network true` "
            "or set [network] enabled = true in vm.toml"
        )
        for arch in ("aarch64", "x86_64"):
            with patch("simbox.doctor.platform.machine", return_value=arch):
                res_256 = _check_arm64_tcg(paths)
            assert res_256.severity is Severity.WARN
            assert expected_net_hint in res_256.fix_hint
            assert "--network true (" not in res_256.fix_hint

    def test_wave3_round8_entry_discovery_and_vm_toml_inspection_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import errno

        from simbox.doctor import _check_arm64_tcg, _check_vm_storage, _collect_reims_vm_dirs

        paths = SimboxPaths(home=tmp_path / "simbox_r8")
        cfg_dir = tmp_path / "cfg_r8"
        data_dir = tmp_path / "data_r8"
        cfg_dir.mkdir(parents=True)
        data_dir.mkdir(parents=True)
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", str(cfg_dir))
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(data_dir))
        mounts = tmp_path / "mounts_r8"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n",
            encoding="utf-8",
        )
        monkeypatch.setattr("simbox.doctor._PROC_MOUNTS", mounts)

        # 1. Finding 1a: Single registry entry with unexpandable ~missing_user/vm dir and empty
        #    data tree -> Severity.WARN (incomplete discovery), never Severity.OK.
        reg_file = cfg_dir / "vms.toml"
        reg_file.write_text(
            '[[vm]]\nname = "ghost\\nctrl"\ndir = "~simbox_nonexistent_r8_99999/vm"\n',
            encoding="utf-8",
        )
        disc_errs: list[str] = []
        assert _collect_reims_vm_dirs(errors=disc_errs) == []
        assert len(disc_errs) == 2
        assert any("missing or invalid name" in err for err in disc_errs)
        assert any("~simbox_nonexistent_r8_99999/vm" in err for err in disc_errs)
        assert all("\n" not in err for err in disc_errs)

        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_tilde_arm = _check_arm64_tcg(paths)
            res_tilde_storage = _check_vm_storage()
        assert res_tilde_arm.severity is Severity.WARN
        assert "~simbox_nonexistent_r8_99999/vm" in res_tilde_arm.summary
        assert "No arm64 vmapple VMs configured" not in res_tilde_arm.summary
        assert "\n" not in res_tilde_arm.summary
        assert res_tilde_storage.severity is Severity.WARN
        assert "~simbox_nonexistent_r8_99999/vm" in res_tilde_storage.summary
        assert "No reims-ctl VM disks found yet" not in res_tilde_storage.summary

        # Registry entry with embedded NUL / non-string dir also records sanitized error.
        reg_file.write_text(
            '[[vm]]\nname = "non-str"\ndir = 123\n'
            '[[vm]]\nname = "nul-dir"\ndir = "/tmp/bad\\u0000vm"\n',
            encoding="utf-8",
        )
        disc_errs.clear()
        assert _collect_reims_vm_dirs(errors=disc_errs) == []
        assert len(disc_errs) == 2
        assert any("non-str" in err for err in disc_errs)
        assert any("nul-dir" in err and "\\x00" in err for err in disc_errs)
        reg_file.unlink()

        # 2. Finding 1b: vms_root entry raising OSError / RuntimeError on .resolve() ->
        #    Severity.WARN instead of Severity.OK, while sibling entries remain discoverable.
        broken_root_entry = data_dir / "vms" / "broken_resolve_vm"
        broken_root_entry.mkdir(parents=True)
        orig_resolve = Path.resolve

        for resolve_exc in (
            OSError(errno.EACCES, "Permission denied"),
            RuntimeError("Symlink loop"),
        ):

            def fail_entry_resolve(
                self: Path, strict: bool = False, _exc: Exception = resolve_exc
            ) -> Path:
                if self == broken_root_entry:
                    raise _exc
                return orig_resolve(self, strict=strict)

            with (
                patch.object(Path, "resolve", fail_entry_resolve),
                patch("simbox.doctor.platform.machine", return_value="x86_64"),
            ):
                disc_errs.clear()
                assert _collect_reims_vm_dirs(errors=disc_errs) == []
                assert len(disc_errs) == 1
                assert "broken_resolve_vm" in disc_errs[0]
                res_res_arm = _check_arm64_tcg(paths)
                res_res_storage = _check_vm_storage()
            assert res_res_arm.severity is Severity.WARN
            assert "broken_resolve_vm" in res_res_arm.summary
            assert "No arm64 vmapple VMs configured" not in res_res_arm.summary
            assert res_res_storage.severity is Severity.WARN
            assert "broken_resolve_vm" in res_res_storage.summary
        broken_root_entry.rmdir()

        # 3. Finding 2a: Arbitrary empty non-VM subdir in vms_root (reg_name is None, no vm.toml)
        #    is skipped silently -> Severity.OK.
        empty_subdir = data_dir / "vms" / "scratch_non_vm_dir"
        empty_subdir.mkdir(parents=True)
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            assert _check_arm64_tcg(paths).severity is Severity.OK
            assert _check_vm_storage().severity is Severity.OK

        # Registered VM (reg_name is not None) missing vm.toml -> Severity.WARN!
        reg_file.write_text(
            f'[[vm]]\nname = "missing-toml-vm"\ndir = {_toml_str(empty_subdir)}\n',
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_missing_reg_arm = _check_arm64_tcg(paths)
            res_missing_reg_storage = _check_vm_storage()
        assert res_missing_reg_arm.severity is Severity.WARN
        assert "missing-toml-vm" in res_missing_reg_arm.summary
        assert res_missing_reg_storage.severity is Severity.WARN
        assert "missing-toml-vm" in res_missing_reg_storage.summary
        reg_file.unlink()
        empty_subdir.rmdir()

        # 4. Finding 2b: Malformed / unreadable vm.toml ALONE -> Severity.WARN (never OK).
        bad_vm = data_dir / "vms" / "corrupt_r8"
        bad_vm.mkdir(parents=True)
        (bad_vm / "vm.toml").write_text("cpus = [broken\n", encoding="utf-8")
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_alone_arm = _check_arm64_tcg(paths)
            res_alone_storage = _check_vm_storage()
        assert res_alone_arm.severity is Severity.WARN
        assert "corrupt_r8" in res_alone_arm.summary
        assert "vm.toml" in res_alone_arm.summary
        assert "No arm64 vmapple VMs configured" not in res_alone_arm.summary
        assert res_alone_storage.severity is Severity.WARN
        assert "corrupt_r8" in res_alone_storage.summary
        assert "vm.toml" in res_alone_storage.summary

        # Unreadable (PermissionError) vm.toml ALONE -> Severity.WARN
        bad_toml = bad_vm / "vm.toml"

        def fail_vm_toml_perm(
            path: Path, max_bytes: int, *, follow_symlinks: bool = False
        ) -> bytes:
            if path == bad_toml:
                raise PermissionError(errno.EACCES, "Permission denied", str(path))
            raise FileNotFoundError(path)

        with (
            patch("simbox.doctor._read_bounded_regular_bytes", side_effect=fail_vm_toml_perm),
            patch("simbox.doctor.platform.machine", return_value="x86_64"),
        ):
            res_perm_alone_arm = _check_arm64_tcg(paths)
            res_perm_alone_storage = _check_vm_storage()
        assert res_perm_alone_arm.severity is Severity.WARN
        assert "corrupt_r8" in res_perm_alone_arm.summary
        assert "Permission denied" in res_perm_alone_arm.summary
        assert res_perm_alone_storage.severity is Severity.WARN
        assert "corrupt_r8" in res_perm_alone_storage.summary

        # 5. Finding 2c: Malformed vm.toml ALONGSIDE a healthy sibling VM -> Severity.WARN
        #    reporting BOTH the healthy sibling and incomplete discovery.
        good_vm = data_dir / "vms" / "healthy_r8"
        good_vm.mkdir(parents=True)
        (good_vm / "disk.img").write_bytes(b"raw")
        (good_vm / "vm.toml").write_text(
            'name = "healthy-r8"\nprofile = "vmapple-arm64"\ncpus = 4\n'
            'disk = "disk.img"\n[network]\nenabled = true\n',
            encoding="utf-8",
        )
        with (
            patch("simbox.doctor.platform.machine", return_value="x86_64"),
            patch("simbox.doctor.detect_btrfs_nocomp", return_value=True),
        ):
            res_mixed_arm = _check_arm64_tcg(paths)
            res_mixed_storage = _check_vm_storage()
        assert res_mixed_arm.severity is Severity.WARN
        assert (
            "1 discovered arm64 vmapple VM(s) healthy, but VM discovery was incomplete"
            in res_mixed_arm.summary
        )
        assert "corrupt_r8" in res_mixed_arm.detail
        assert res_mixed_storage.severity is Severity.WARN
        assert (
            "Confirmed compression=none on 1 btrfs VM disk(s), but VM discovery was incomplete"
            in res_mixed_storage.summary
        )
        assert "corrupt_r8" in res_mixed_storage.detail

    def test_wave3_round8_real_fs_symlink_loops_eacces_and_registered_labels(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.doctor import _check_arm64_tcg, _check_vm_storage, _collect_reims_vm_dirs

        paths = SimboxPaths(home=tmp_path / "simbox_r8_real")
        cfg_dir = tmp_path / "cfg_r8_real"
        data_dir = tmp_path / "data_r8_real"
        vms_root = data_dir / "vms"
        cfg_dir.mkdir(parents=True)
        vms_root.mkdir(parents=True)
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", str(cfg_dir))
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(data_dir))
        mounts = tmp_path / "mounts_r8_real"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n",
            encoding="utf-8",
        )
        monkeypatch.setattr("simbox.doctor._PROC_MOUNTS", mounts)
        reg_file = cfg_dir / "vms.toml"

        # 1. Real symlink loop under vms_root (NO mocks!) -> Severity.WARN
        loop_a = vms_root / "loop_a"
        loop_b = vms_root / "loop_b"
        loop_a.symlink_to(loop_b)
        loop_b.symlink_to(loop_a)
        disc_errs: list[str] = []
        assert _collect_reims_vm_dirs(errors=disc_errs) == []
        assert len(disc_errs) == 2
        assert any("loop_a" in err for err in disc_errs)
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_loop_arm = _check_arm64_tcg(paths)
            res_loop_storage = _check_vm_storage()
        assert res_loop_arm.severity is Severity.WARN
        assert "loop_a" in res_loop_arm.summary
        assert res_loop_storage.severity is Severity.WARN
        assert "loop_a" in res_loop_storage.summary
        loop_a.unlink()
        loop_b.unlink()

        # 2. Real chmod 0o000 parent dir (both vms.toml entry and symlink in vms_root)
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            locked_parent = tmp_path / "locked_parent_r8"
            locked_vm = locked_parent / "secret_vm"
            locked_vm.mkdir(parents=True)
            locked_parent.chmod(0o000)
            try:
                reg_file.write_text(
                    f'[[vm]]\nname = "locked-reg"\ndir = {_toml_str(locked_vm)}\n',
                    encoding="utf-8",
                )
                disc_errs.clear()
                assert _collect_reims_vm_dirs(errors=disc_errs) == []
                assert len(disc_errs) == 1
                assert "locked-reg" in disc_errs[0]
                with patch("simbox.doctor.platform.machine", return_value="x86_64"):
                    assert _check_arm64_tcg(paths).severity is Severity.WARN
                    assert _check_vm_storage().severity is Severity.WARN
                reg_file.unlink()

                link_to_locked = vms_root / "link_to_locked"
                link_to_locked.symlink_to(locked_vm)
                try:
                    disc_errs.clear()
                    assert _collect_reims_vm_dirs(errors=disc_errs) == []
                    assert len(disc_errs) == 1
                    assert "link_to_locked" in disc_errs[0]
                    with patch("simbox.doctor.platform.machine", return_value="x86_64"):
                        assert _check_arm64_tcg(paths).severity is Severity.WARN
                        assert _check_vm_storage().severity is Severity.WARN
                finally:
                    link_to_locked.unlink()
            finally:
                locked_parent.chmod(0o755)

        # 3. Missing directory and regular-file (non-directory) entries in vms.toml -> WARN
        not_a_dir = tmp_path / "regular_file_not_dir"
        not_a_dir.write_text("not a dir", encoding="utf-8")
        missing_dir = tmp_path / "does_not_exist_vm_r8"
        reg_file.write_text(
            f'[[vm]]\nname = "missing-dir-vm"\ndir = {_toml_str(missing_dir)}\n'
            f'[[vm]]\nname = "file-not-dir-vm"\ndir = {_toml_str(not_a_dir)}\n',
            encoding="utf-8",
        )
        disc_errs.clear()
        assert _collect_reims_vm_dirs(errors=disc_errs) == []
        assert len(disc_errs) == 2
        assert any("missing-dir-vm" in err for err in disc_errs)
        assert any("file-not-dir-vm" in err and "not a directory" in err for err in disc_errs)
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            assert _check_arm64_tcg(paths).severity is Severity.WARN
            assert _check_vm_storage().severity is Severity.WARN

        # 4. Registered vms.toml entry with control-char or missing name whose dir lacks vm.toml
        #    MUST still report missing vm.toml (reg_name is None, but reg_label is preserved!).
        empty_ctrl_dir = tmp_path / "empty_ctrl_reg_dir"
        empty_ctrl_dir.mkdir()
        empty_unnamed_dir = tmp_path / "empty_unnamed_reg_dir"
        empty_unnamed_dir.mkdir()
        reg_file.write_text(
            f'[[vm]]\nname = "bad\\nname"\ndir = {_toml_str(empty_ctrl_dir)}\n'
            f"[[vm]]\ndir = {_toml_str(empty_unnamed_dir)}\n",
            encoding="utf-8",
        )
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_ctrl_arm = _check_arm64_tcg(paths)
            res_ctrl_storage = _check_vm_storage()
        assert res_ctrl_arm.severity is Severity.WARN
        assert "bad\\nname" in res_ctrl_arm.summary
        assert "entry #2" in res_ctrl_arm.summary
        assert "\n" not in res_ctrl_arm.summary
        assert res_ctrl_storage.severity is Severity.WARN
        assert "bad\\nname" in res_ctrl_storage.summary
        assert "entry #2" in res_ctrl_storage.summary

        # 5. Missing/invalid registry name records a discovery error even when the VM's vm.toml
        #    is healthy, and duplicate registry names suppress targeted repair commands in favor
        #    of manual guidance while still inspecting every registered directory.
        unnamed_healthy = tmp_path / "unnamed_healthy_vm"
        unnamed_healthy.mkdir()
        (unnamed_healthy / "disk.img").write_bytes(b"raw")
        (unnamed_healthy / "vm.toml").write_text(
            'name = "unnamed-vm"\nprofile = "vmapple-arm64"\ncpus = 4\n'
            'disk = "disk.img"\n[network]\nenabled = true\n',
            encoding="utf-8",
        )
        reg_file.write_text(
            f"[[vm]]\ndir = {_toml_str(unnamed_healthy)}\n",
            encoding="utf-8",
        )
        disc_errs.clear()
        collected_unnamed = _collect_reims_vm_dirs(errors=disc_errs)
        assert collected_unnamed == [(unnamed_healthy.resolve(), None)]
        assert any("missing or invalid name" in err for err in disc_errs)
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_unnamed_arm = _check_arm64_tcg(paths)
        assert res_unnamed_arm.severity is Severity.WARN
        assert "VM discovery was incomplete" in res_unnamed_arm.summary
        assert "missing or invalid name" in res_unnamed_arm.detail

        dup_first = tmp_path / "dup_first_vm"
        dup_second = tmp_path / "dup_second_vm"
        dup_first.mkdir()
        dup_second.mkdir()
        (dup_first / "disk.img").write_bytes(b"raw")
        (dup_second / "disk.img").write_bytes(b"raw")
        (dup_first / "vm.toml").write_text(
            'name = "dup-healthy"\nprofile = "vmapple-arm64"\ncpus = 4\n'
            'disk = "disk.img"\n[network]\nenabled = true\n',
            encoding="utf-8",
        )
        (dup_second / "vm.toml").write_text(
            'name = "dup-broken"\nprofile = "vmapple-arm64"\ncpus = 4\n'
            'disk = "disk.img"\n[network]\nenabled = false\n',
            encoding="utf-8",
        )
        dup_third = tmp_path / "dup_third_vm"
        dup_third.mkdir()
        (dup_third / "disk.img").write_bytes(b"raw")
        (dup_third / "vm.toml").write_text(
            'name = "dup-third"\nprofile = "vmapple-arm64"\ncpus = 4\n'
            'disk = "disk.img"\n[network]\nenabled = true\n',
            encoding="utf-8",
        )
        reg_file.write_text(
            f'[[vm]]\nname = "macos27"\ndir = {_toml_str(dup_first)}\n'
            f'[[vm]]\nname = "macos27"\ndir = {_toml_str(dup_second)}\n'
            f'[[vm]]\nname = "macos27"\ndir = {_toml_str(dup_third)}\n',
            encoding="utf-8",
        )
        disc_errs.clear()
        collected_dups = _collect_reims_vm_dirs(errors=disc_errs)
        assert collected_dups == [
            (dup_first.resolve(), None),
            (dup_second.resolve(), None),
            (dup_third.resolve(), None),
        ]
        dup_name_errs = [
            err for err in disc_errs if "duplicate VM name" in err and "macos27" in err
        ]
        assert len(dup_name_errs) == 1
        fake_home_dup = tmp_path / "home_dup_r9"
        monkeypatch.setenv("HOME", str(fake_home_dup))
        ctl_bin_dup = fake_home_dup / ".cargo" / "bin" / "reims-ctl"
        ctl_bin_dup.parent.mkdir(parents=True, exist_ok=True)
        ctl_bin_dup.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        ctl_bin_dup.chmod(0o755)
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            res_dup_arm = _check_arm64_tcg(paths)
        assert res_dup_arm.severity is Severity.WARN
        assert "dup-broken" in res_dup_arm.summary
        assert "reims-ctl set macos27" not in res_dup_arm.fix_hint
        assert "Set [network] enabled = true in the VM's vm.toml" in res_dup_arm.fix_hint

        mounts = tmp_path / "mounts_dup_r9"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n", encoding="utf-8"
        )
        monkeypatch.setattr("simbox.doctor._PROC_MOUNTS", mounts)
        with patch(
            "simbox.doctor.detect_btrfs_nocomp",
            side_effect=lambda p: p.parent == dup_first.resolve(),
        ):
            res_dup_storage = _check_vm_storage()
        assert res_dup_storage.severity is Severity.WARN
        assert "dup-broken" in res_dup_storage.summary
        assert "simbox vm optimize macos27" not in res_dup_storage.fix_hint
        assert "btrfs property set" in res_dup_storage.fix_hint


class TestWave4AmdAvicDoctorHint:
    def test_kvm_tuning_reports_informational_avic_hint_when_cpu_supports_and_disabled(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.doctor import _check_kvm_tuning

        thp = tmp_path / "thp"
        thp.write_text("always [madvise] never\n", encoding="utf-8")
        poll = tmp_path / "poll"
        poll.write_text("200000\n", encoding="utf-8")
        avic = tmp_path / "avic"
        cpuinfo = tmp_path / "cpuinfo"
        cpuinfo.write_text("processor\t: 0\nflags\t\t: fpu vme avx2 avic svm\n", encoding="utf-8")

        monkeypatch.setattr("simbox.doctor._SYS_THP_ENABLED", thp)
        monkeypatch.setattr("simbox.doctor._SYS_KVM_HALT_POLL_NS", poll)
        monkeypatch.setattr("simbox.doctor._SYS_KVM_AMD_AVIC", avic)
        monkeypatch.setattr("simbox.doctor._PROC_CPUINFO", cpuinfo)

        # Disabled with 'N' or '0' + CPU has 'avic' -> Severity.OK + informational hint in detail.
        for disabled_val in ("N\n", "0\n"):
            avic.write_text(disabled_val, encoding="utf-8")
            res = _check_kvm_tuning()
            assert res.severity is Severity.OK
            assert (
                "CPU supports AMD AVIC; optional kernel param kvm_amd.avic=1 "
                "can reduce LAPIC VMEXITs"
            ) in res.detail

        # Enabled ('Y' / '1') -> no hint.
        for enabled_val in ("Y\n", "1\n"):
            avic.write_text(enabled_val, encoding="utf-8")
            res_on = _check_kvm_tuning()
            assert res_on.severity is Severity.OK
            assert "kvm_amd.avic=1" not in res_on.detail

        # Disabled ('N'), but CPU lacks 'avic' flag -> no hint.
        avic.write_text("N\n", encoding="utf-8")
        cpuinfo.write_text("processor\t: 0\nflags\t\t: fpu vme avx2\n", encoding="utf-8")
        res_no_cpu_avic = _check_kvm_tuning()
        assert res_no_cpu_avic.severity is Severity.OK
        assert "kvm_amd.avic=1" not in res_no_cpu_avic.detail


class TestMultiVendorKvmAndZramDoctor:
    def test_intel_apicv_ept_arm64_and_zram_probes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.doctor import _check_kvm_tuning

        thp = tmp_path / "thp"
        thp.write_text("always [madvise] never\n", encoding="utf-8")
        apicv = tmp_path / "enable_apicv"
        apicv.write_text("N\n", encoding="utf-8")
        ept = tmp_path / "ept"
        ept.write_text("Y\n", encoding="utf-8")
        swaps = tmp_path / "swaps"
        swaps.write_text(
            "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
            "/dev/zram0                              partition\t15625212\t0\t\t100\n",
            encoding="utf-8",
        )
        monkeypatch.setattr("simbox.doctor._SYS_THP_ENABLED", thp)
        monkeypatch.setattr("simbox.doctor._SYS_KVM_INTEL_APICV", apicv)
        monkeypatch.setattr("simbox.doctor._SYS_KVM_INTEL_EPT", ept)
        monkeypatch.setattr("simbox.doctor._PROC_SWAPS", swaps)

        res = _check_kvm_tuning()
        assert res.severity is Severity.OK
        assert "intel_apicv=N" in res.detail
        assert "kvm_intel.enable_apicv=1" in res.detail
        assert "intel_ept=Y" in res.detail
        assert "zram=active" in res.detail

        apicv.write_text("Y\n", encoding="utf-8")
        swaps.write_text(
            "Filename\tType\tSize\tUsed\tPriority\n/swapfile file 1024 0 -2\n",
            encoding="utf-8",
        )
        fake_kvm = tmp_path / "kvm"
        fake_kvm.write_text("", encoding="utf-8")
        monkeypatch.setattr("simbox.doctor._DEV_KVM", fake_kvm)
        monkeypatch.setattr("simbox.doctor.platform.system", lambda: "Linux")
        monkeypatch.setattr("simbox.doctor.platform.machine", lambda: "aarch64")
        res_arm = _check_kvm_tuning()
        assert "kvm_intel.enable_apicv=1" not in res_arm.detail
        assert "arm64_kvm=native" in res_arm.detail
        assert "zram=inactive" in res_arm.detail

        # No arm64_kvm=native on Darwin or without /dev/kvm
        monkeypatch.setattr("simbox.doctor.platform.system", lambda: "Darwin")
        res_darwin = _check_kvm_tuning()
        assert "arm64_kvm=native" not in res_darwin.detail

        monkeypatch.setattr("simbox.doctor.platform.system", lambda: "Linux")
        monkeypatch.setattr("simbox.doctor._DEV_KVM", tmp_path / "no-kvm")
        res_nokvm = _check_kvm_tuning()
        assert "arm64_kvm=native" not in res_nokvm.detail

        # Readable /proc/swaps alone must NOT mask unavailable KVM/THP sysfs probes
        monkeypatch.setattr("simbox.doctor._SYS_THP_ENABLED", tmp_path / "missing-thp")
        monkeypatch.setattr("simbox.doctor._SYS_KVM_INTEL_APICV", tmp_path / "missing-apicv")
        monkeypatch.setattr("simbox.doctor._SYS_KVM_INTEL_EPT", tmp_path / "missing-ept")
        res_swaps_only = _check_kvm_tuning()
        assert "unavailable" in res_swaps_only.summary
        assert "zram=inactive" in res_swaps_only.detail

        # ARM64 Linux with /dev/kvm present but unreadable sysfs still reports unavailable
        # while retaining arm64_kvm=native in detail
        monkeypatch.setattr("simbox.doctor._DEV_KVM", fake_kvm)
        monkeypatch.setattr("simbox.doctor._SYS_KVM_HALT_POLL_NS", tmp_path / "missing-hp")
        monkeypatch.setattr("simbox.doctor._SYS_KVM_AMD_AVIC", tmp_path / "missing-avic")
        monkeypatch.setattr("simbox.doctor._SYS_THP_SHMEM_ENABLED", tmp_path / "missing-shmem")
        res_arm_unavail = _check_kvm_tuning()
        assert "unavailable" in res_arm_unavail.summary
        assert "arm64_kvm=native" in res_arm_unavail.detail
