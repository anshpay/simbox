from __future__ import annotations

import ctypes
import errno
import json
import os
import stat
import struct
import subprocess
import tomllib
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from simbox.errors import DiskSpaceError, VmError
from simbox.iphone import SshConfig
from simbox.optimize import (
    DEFAULT_Q35_CPU_FLAGS,
    OPTIMAL_REIMS_VGPU_LOG_LEVEL,
    RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE,
    SAFE_X86_EXTRA_CPU_FLAGS,
    PinResult,
    detect_btrfs_nocomp,
    discover_physical_core_cpus,
    has_external_disk_snapshots,
    optimize_vm,
    pin_vm_threads,
    read_host_cpuinfo_flags,
    resolve_live_vm_pid,
    set_btrfs_compression_none,
    update_vm_toml_cpu_flags,
    vm_lifecycle_lock,
)
from simbox.optimize.pinning import _arg_references_pidfile
from simbox.paths import SimboxPaths
from simbox.vm import VmManager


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


_SAMPLE_Q35_TOML = """\
name = "macos26"
profile = "q35-x86_64"
cpus = 4
memory_mib = 8192
disk = "disk.qcow2"
disk_format = "qcow2"

[network]
enabled = true
ssh_port = 2223

[logs]
enabled = true
level = "info"

[q35]
opencore = "opencore.qcow2"
cpu_model = "Skylake-Client-noTSX-IBRS"
cpu_flags = "+ssse3,+sse4.2,+popcnt,+avx,+aes,+xsave,+xsaveopt,check" # keep comment
disk_controller = "nvme"
"""

_SAMPLE_VMAPPLE_TOML = """\
name = "macos27"
profile = "vmapple-arm64"
cpus = 4
memory_mib = 8192
disk = "disk.img"
disk_format = "raw"

[logs]
enabled = true
level = "info"

[vmapple]
aux = "aux.img"
"""


def _make_fake_proc(
    proc_root: Path,
    pid: int,
    *,
    exe: str = "/usr/bin/qemu-system-x86_64",
    pidfile: Path,
    stat_state: str = "S",
    task_tids: list[int] | None = None,
) -> None:
    pdir = proc_root / str(pid)
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "stat").write_text(f"{pid} (qemu-system-x86) {stat_state} 1 1 1\n", encoding="utf-8")
    cmdline = (
        b"\x00".join([exe.encode(), b"-pidfile", str(pidfile).encode(), b"-name", b"macos26"])
        + b"\x00"
    )
    (pdir / "cmdline").write_bytes(cmdline)
    task_dir = pdir / "task"
    task_dir.mkdir(exist_ok=True)
    for tid in task_tids or [pid]:
        (task_dir / str(tid)).mkdir(exist_ok=True)


def _make_fake_sysfs_smt_8core(sysfs_root: Path) -> None:
    """Create a 1-package, 8-core, 16-thread AMD Ryzen-style SMT topology (0/8, 1/9, ...)."""
    for core in range(8):
        for cpu_id in (core, core + 8):
            topo = sysfs_root / f"cpu{cpu_id}" / "topology"
            topo.mkdir(parents=True, exist_ok=True)
            (topo / "physical_package_id").write_text("0\n", encoding="utf-8")
            (topo / "core_id").write_text(f"{core}\n", encoding="utf-8")


class TestBtrfsHelpers:
    def test_detect_btrfs_nocomp_reads_ioctl_bit(self, tmp_path: Path) -> None:
        disk = tmp_path / "disk.qcow2"
        disk.write_bytes(b"data")

        def fake_ioctl_set(_fd: int, _req: int, buf: Any, _mutate: bool = True) -> int:
            assert isinstance(buf, bytearray)
            assert len(buf) >= max(ctypes.sizeof(ctypes.c_long), 4)
            struct.pack_into("@I", buf, 0, 0x00000400)  # FS_NOCOMP_FL in native 32-bit int
            return 0

        def fake_ioctl_clear_with_high_garbage(
            _fd: int, _req: int, buf: Any, _mutate: bool = True
        ) -> int:
            assert isinstance(buf, bytearray)
            struct.pack_into("@I", buf, 0, 0)
            if len(buf) >= 8:
                struct.pack_into("@I", buf, 4, 0x00000400)  # high word must be ignored
            return 0

        with (
            patch("sys.platform", "linux"),
            patch("fcntl.ioctl", side_effect=fake_ioctl_set),
        ):
            assert detect_btrfs_nocomp(disk) is True

        with (
            patch("sys.platform", "linux"),
            patch("fcntl.ioctl", side_effect=fake_ioctl_clear_with_high_garbage),
        ):
            assert detect_btrfs_nocomp(disk) is False

    def test_detect_btrfs_nocomp_returns_none_on_unsupported_or_symlink_or_non_linux(
        self, tmp_path: Path
    ) -> None:
        disk = tmp_path / "disk.qcow2"
        disk.write_bytes(b"data")
        link = tmp_path / "link.qcow2"
        link.symlink_to(disk)

        assert detect_btrfs_nocomp(link) is None
        assert detect_btrfs_nocomp(tmp_path) is None
        assert detect_btrfs_nocomp(tmp_path / "missing") is None

        with patch("sys.platform", "darwin"):
            assert detect_btrfs_nocomp(disk) is None

        with (
            patch("sys.platform", "linux"),
            patch(
                "fcntl.ioctl",
                side_effect=OSError(errno.ENOTTY, "Inappropriate ioctl"),
            ),
        ):
            assert detect_btrfs_nocomp(disk) is None

    def test_set_btrfs_compression_none_validates_and_invokes_btrfs(self, tmp_path: Path) -> None:
        disk = tmp_path / "disk.qcow2"
        disk.write_bytes(b"data")
        link = tmp_path / "link.qcow2"
        link.symlink_to(disk)

        with pytest.raises(VmError, match="symlink"):
            set_btrfs_compression_none(link)
        with pytest.raises(VmError, match="non-regular"):
            set_btrfs_compression_none(tmp_path)
        with pytest.raises(VmError, match="Invalid disk path"):
            set_btrfs_compression_none(Path("bad\x00path"))

        with (
            patch("shutil.which", return_value=None),
            pytest.raises(VmError, match="btrfs command not found"),
        ):
            set_btrfs_compression_none(disk)

        fake_ok = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
        with (
            patch("shutil.which", return_value="/usr/bin/btrfs"),
            patch("subprocess.run", return_value=fake_ok) as mock_run,
        ):
            assert set_btrfs_compression_none(disk) is True
            argv = mock_run.call_args.args[0]
            assert argv == [
                "/usr/bin/btrfs",
                "property",
                "set",
                "--",
                str(disk),
                "compression",
                "none",
            ]
            assert mock_run.call_args.kwargs["env"]["LC_ALL"] == "C"

    def test_has_external_disk_snapshots(self, tmp_path: Path) -> None:
        vm_dir = tmp_path / "vm1"
        vm_dir.mkdir()
        assert has_external_disk_snapshots(vm_dir) is False

        (vm_dir / "snapshots" / "snap1" / "disks").mkdir(parents=True)
        assert has_external_disk_snapshots(vm_dir) is False

        (vm_dir / "snapshots" / "snap1" / "disks" / "disk.img").write_bytes(b"reflink")
        assert has_external_disk_snapshots(vm_dir) is True

    def test_has_external_disk_snapshots_fails_closed_on_symlinks_and_permission_errors(
        self, tmp_path: Path
    ) -> None:
        outside = tmp_path / "outside_dir"
        outside.mkdir()

        # 1. Symlinked snapshots/ directory fails closed
        vm_sym_root = tmp_path / "vm_sym_root"
        vm_sym_root.mkdir()
        (vm_sym_root / "snapshots").symlink_to(outside)
        assert has_external_disk_snapshots(vm_sym_root) is True

        # 2. Symlinked <snap>/ directory fails closed
        vm_sym_snap = tmp_path / "vm_sym_snap"
        (vm_sym_snap / "snapshots").mkdir(parents=True)
        (vm_sym_snap / "snapshots" / "s1").symlink_to(outside)
        assert has_external_disk_snapshots(vm_sym_snap) is True

        # 3. Symlinked <snap>/disks/ directory fails closed
        vm_sym_disks = tmp_path / "vm_sym_disks"
        (vm_sym_disks / "snapshots" / "s1").mkdir(parents=True)
        (vm_sym_disks / "snapshots" / "s1" / "disks").symlink_to(outside)
        assert has_external_disk_snapshots(vm_sym_disks) is True

        # 4. PermissionError on lstat fails closed (while FileNotFoundError returns False)
        vm_perm = tmp_path / "vm_perm"
        vm_perm.mkdir()
        with patch("os.lstat", side_effect=PermissionError("denied")):
            assert has_external_disk_snapshots(vm_perm) is True

        # 5. PermissionError on <snap>/disks lstat fails closed
        vm_perm_disks = tmp_path / "vm_perm_disks"
        (vm_perm_disks / "snapshots" / "s1" / "disks").mkdir(parents=True)
        real_lstat = os.lstat

        def deny_disks(p: os.PathLike[str] | str) -> os.stat_result:
            if Path(p).name == "disks":
                raise PermissionError("cannot stat disks")
            return real_lstat(p)

        with patch("os.lstat", side_effect=deny_disks):
            assert has_external_disk_snapshots(vm_perm_disks) is True


class TestTopologyPidAndPinning:
    def test_discover_physical_core_cpus_splits_smt_siblings(self, tmp_path: Path) -> None:
        _make_fake_sysfs_smt_8core(tmp_path)
        primary, secondary = discover_physical_core_cpus(
            allowed_cpus=set(range(16)),
            sysfs_cpu_root=tmp_path,
        )
        assert primary == [0, 1, 2, 3, 4, 5, 6, 7]
        assert secondary == [8, 9, 10, 11, 12, 13, 14, 15]

    def test_discover_physical_core_cpus_falls_back_when_sysfs_missing(
        self, tmp_path: Path
    ) -> None:
        primary, secondary = discover_physical_core_cpus(
            allowed_cpus={3, 1, 0, 2},
            sysfs_cpu_root=tmp_path / "missing",
        )
        assert primary == [0, 1, 2, 3]
        assert secondary == []

    def test_discover_physical_core_cpus_rejects_bool_cpu(self) -> None:
        with pytest.raises(VmError, match="allowed_cpus"):
            discover_physical_core_cpus(allowed_cpus={True})  # type: ignore[arg-type]

    def test_resolve_live_vm_pid_verifies_cmdline_and_rejects_stale_or_symlink(
        self, tmp_path: Path
    ) -> None:
        vm_dir = tmp_path / "vm"
        vm_dir.mkdir()
        proc_root = tmp_path / "proc"
        pid_file = vm_dir / "qemu.pid"
        pid_file.write_text("4242\n", encoding="utf-8")
        _make_fake_proc(proc_root, 4242, pidfile=pid_file)

        assert resolve_live_vm_pid(vm_dir, proc_root=proc_root) == 4242

        # Zombie process is rejected
        _make_fake_proc(proc_root, 4242, pidfile=pid_file, stat_state="Z")
        assert resolve_live_vm_pid(vm_dir, proc_root=proc_root) is None

        # Unrelated recycled PID (non-qemu or different pidfile) is rejected
        _make_fake_proc(proc_root, 4242, exe="/usr/bin/python3", pidfile=pid_file)
        assert resolve_live_vm_pid(vm_dir, proc_root=proc_root) is None

        _make_fake_proc(proc_root, 4242, pidfile=tmp_path / "other" / "qemu.pid")
        assert resolve_live_vm_pid(vm_dir, proc_root=proc_root) is None

        # Symlinked qemu.pid is rejected
        real_pid = tmp_path / "real.pid"
        real_pid.write_text("4242\n", encoding="utf-8")
        pid_file.unlink()
        pid_file.symlink_to(real_pid)
        _make_fake_proc(proc_root, 4242, pidfile=pid_file)
        assert resolve_live_vm_pid(vm_dir, proc_root=proc_root) is None

    def test_pin_vm_threads_pins_vcpus_1to1_and_helpers_to_remaining_cores(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims"))
        mgr = VmManager(paths)
        vm_dir = mgr.vm_dir("macos26")
        vm_dir.mkdir(parents=True)
        pid_file = vm_dir / "qemu.pid"
        pid_file.write_text("5000\n", encoding="utf-8")

        proc_root = tmp_path / "proc"
        _make_fake_proc(
            proc_root,
            5000,
            pidfile=pid_file,
            task_tids=[5000, 5001, 5002, 5003, 5004, 5010, 5011, 5099],
        )
        sysfs_root = tmp_path / "sysfs"
        _make_fake_sysfs_smt_8core(sysfs_root)

        fake_qmp = MagicMock()
        fake_qmp.__enter__.return_value = fake_qmp
        fake_qmp.query_cpus.return_value = [
            {"cpu-index": 2, "thread-id": 5003},
            {"cpu-index": 0, "thread-id": 5001},
            {"cpu-index": 3, "thread-id": 5004},
            {"cpu-index": 1, "thread-id": 5002},
        ]

        affinity_calls: dict[int, set[int]] = {}

        def fake_setaffinity(tid: int, cpus: set[int]) -> None:
            if tid == 5099:
                raise ProcessLookupError("exited worker thread")
            affinity_calls[tid] = set(cpus)

        with (
            patch.object(mgr, "qmp_session", return_value=fake_qmp),
            patch("os.sched_getaffinity", return_value=set(range(16))),
            patch("os.sched_setaffinity", side_effect=fake_setaffinity),
        ):
            res = pin_vm_threads(mgr, "macos26", sysfs_cpu_root=sysfs_root, proc_root=proc_root)

        assert isinstance(res, PinResult)
        assert res.pid == 5000
        assert res.vcpu_pin_map == {0: 0, 1: 1, 2: 2, 3: 3}
        assert res.io_cpus == (4, 5, 6, 7)
        assert res.other_threads_pinned == 3  # 5000, 5010, 5011 (5099 exited cleanly)
        assert affinity_calls[5001] == {0}
        assert affinity_calls[5002] == {1}
        assert affinity_calls[5003] == {2}
        assert affinity_calls[5004] == {3}
        assert affinity_calls[5000] == {4, 5, 6, 7}
        assert affinity_calls[5010] == {4, 5, 6, 7}
        assert affinity_calls[5011] == {4, 5, 6, 7}
        assert res.to_dict()["vcpu_pin_map"] == {0: 0, 1: 1, 2: 2, 3: 3}

    def test_pin_vm_threads_raises_when_vm_stopped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims"))
        mgr = VmManager(paths)
        mgr.vm_dir("macos26").mkdir(parents=True)

        with pytest.raises(VmError, match="not running"):
            pin_vm_threads(mgr, "macos26", proc_root=tmp_path / "proc")

    def test_discover_physical_core_cpus_distinguishes_multi_die_cores(
        self, tmp_path: Path
    ) -> None:
        # Multi-die CPU: package 0, die 0 core 0 (cpus 0, 2) and package 0, die 1 core 0 (cpus 1, 3)
        for cpu_id, die_id in ((0, 0), (1, 1), (2, 0), (3, 1)):
            topo = tmp_path / f"cpu{cpu_id}" / "topology"
            topo.mkdir(parents=True)
            (topo / "physical_package_id").write_text("0\n", encoding="utf-8")
            (topo / "die_id").write_text(f"{die_id}\n", encoding="utf-8")
            (topo / "core_id").write_text("0\n", encoding="utf-8")

        primary, secondary = discover_physical_core_cpus(
            allowed_cpus={0, 1, 2, 3},
            sysfs_cpu_root=tmp_path,
        )
        assert primary == [0, 1]
        assert secondary == [2, 3]

    def test_arg_references_pidfile_is_anchored(self) -> None:
        pid_strs = {"/vm/qemu.pid"}
        assert _arg_references_pidfile("/vm/qemu.pid", pid_strs) is True
        assert _arg_references_pidfile("-pidfile=/vm/qemu.pid", pid_strs) is True
        assert _arg_references_pidfile("/vm/qemu.pid,opt=1", pid_strs) is True
        assert _arg_references_pidfile("file=/vm/qemu.pid,opt=1", pid_strs) is True
        assert _arg_references_pidfile("/other/prefix/vm/qemu.pid,opt=1", pid_strs) is False
        assert _arg_references_pidfile("other=/prefix/vm/qemu.pid,opt=1", pid_strs) is False

    def test_pin_vm_threads_toctou_unowned_tid_shared_tid_saturated_host_and_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims"))
        mgr = VmManager(paths)
        vm_dir = mgr.vm_dir("macos26")
        vm_dir.mkdir(parents=True)
        pid_file = vm_dir / "qemu.pid"
        pid_file.write_text("5000\n", encoding="utf-8")

        proc_root = tmp_path / "proc"
        _make_fake_proc(proc_root, 5000, pidfile=pid_file, task_tids=[5000, 5001, 5002, 5010])
        sysfs_root = tmp_path / "sysfs"
        _make_fake_sysfs_smt_8core(sysfs_root)

        fake_qmp = MagicMock()
        fake_qmp.__enter__.return_value = fake_qmp

        # 1. TOCTOU: PID changes/exits after query_cpus -> raises VmError, no setaffinity called
        fake_qmp.query_cpus.return_value = [{"cpu-index": 0, "thread-id": 5001}]
        with (
            patch("simbox.optimize.pinning.resolve_live_vm_pid", side_effect=[5000, None]),
            patch.object(mgr, "qmp_session", return_value=fake_qmp),
            patch("os.sched_setaffinity") as mock_aff,
            pytest.raises(VmError, match="exited or changed"),
        ):
            pin_vm_threads(mgr, "macos26", sysfs_cpu_root=sysfs_root, proc_root=proc_root)
        mock_aff.assert_not_called()

        # 2. Unowned TID reported by QMP -> raises VmError, no setaffinity called
        fake_qmp.query_cpus.return_value = [{"cpu-index": 0, "thread-id": 9999}]
        with (
            patch.object(mgr, "qmp_session", return_value=fake_qmp),
            patch("os.sched_setaffinity") as mock_aff,
            pytest.raises(VmError, match="does not belong to QEMU PID 5000"),
        ):
            pin_vm_threads(mgr, "macos26", sysfs_cpu_root=sysfs_root, proc_root=proc_root)
        mock_aff.assert_not_called()

        # 3. Shared TID across vCPUs reuses host CPU without clobbering, and reuses qmp param
        fake_qmp.query_cpus.return_value = [
            {"cpu-index": 0, "thread-id": 5001},
            {"cpu-index": 1, "thread-id": 5001},
            {"cpu-index": 2, "thread-id": 5002},
        ]
        aff_log: list[tuple[int, set[int]]] = []
        with (
            patch.object(mgr, "qmp_session") as mock_open_qmp,
            patch("os.sched_getaffinity", return_value=set(range(16))),
            patch(
                "os.sched_setaffinity",
                side_effect=lambda tid, cpus: aff_log.append((tid, set(cpus))),
            ),
        ):
            res_shared = pin_vm_threads(
                mgr, "macos26", sysfs_cpu_root=sysfs_root, proc_root=proc_root, qmp=fake_qmp
            )
        mock_open_qmp.assert_not_called()
        assert res_shared.vcpu_pin_map == {0: 0, 1: 0, 2: 1}
        assert [t for t, _ in aff_log if t in (5001, 5002)] == [5001, 5002]

        # 4. 1-CPU host & saturated-core host fallbacks
        fake_qmp.query_cpus.return_value = [
            {"cpu-index": 0, "thread-id": 5001},
            {"cpu-index": 1, "thread-id": 5002},
        ]
        with (
            patch("os.sched_getaffinity", return_value={0}),
            patch("os.sched_setaffinity"),
        ):
            res_1cpu = pin_vm_threads(
                mgr, "macos26", sysfs_cpu_root=sysfs_root, proc_root=proc_root, qmp=fake_qmp
            )
        assert res_1cpu.vcpu_pin_map == {0: 0, 1: 0}
        assert res_1cpu.io_cpus == (0,)

        # Saturated 2-core (2 logical CPUs) host: all CPUs consumed by vCPUs -> io_cpus = all
        with (
            patch("os.sched_getaffinity", return_value={0, 1}),
            patch("os.sched_setaffinity"),
        ):
            res_sat = pin_vm_threads(
                mgr, "macos26", sysfs_cpu_root=sysfs_root, proc_root=proc_root, qmp=fake_qmp
            )
        assert res_sat.vcpu_pin_map == {0: 0, 1: 1}
        assert res_sat.io_cpus == (0, 1)

        # 5. AttributeError and OSError from sched_setaffinity translate cleanly to VmError
        for exc_obj in (AttributeError("no sched_setaffinity"), PermissionError("EPERM")):
            with (
                patch("os.sched_getaffinity", return_value={0, 1, 2, 3}),
                patch("os.sched_setaffinity", side_effect=exc_obj),
                pytest.raises(VmError, match="Failed to pin guest vCPU"),
            ):
                pin_vm_threads(
                    mgr, "macos26", sysfs_cpu_root=sysfs_root, proc_root=proc_root, qmp=fake_qmp
                )


class TestCpuFlagsAndVmTomlUpdate:
    def test_read_host_cpuinfo_flags(self, tmp_path: Path) -> None:
        cpuinfo = tmp_path / "cpuinfo"
        cpuinfo.write_text(
            "processor\t: 0\n"
            "flags\t\t: fpu vme clflushopt fsrm rdpid xsavec xgetbv1 avx2\n"
            "processor\t: 1\n"
            "flags\t\t: ignored_second\n",
            encoding="utf-8",
        )
        flags = read_host_cpuinfo_flags(cpuinfo)
        assert {"clflushopt", "fsrm", "rdpid", "xsavec", "xgetbv1"}.issubset(flags)
        assert "ignored_second" not in flags
        assert read_host_cpuinfo_flags(tmp_path / "missing") == set()

    def test_update_vm_toml_cpu_flags_appends_before_check_and_is_idempotent(
        self, tmp_path: Path
    ) -> None:
        vm_dir = tmp_path / "vm"
        vm_dir.mkdir()
        toml_path = vm_dir / "vm.toml"
        toml_path.write_text(_SAMPLE_Q35_TOML, encoding="utf-8")
        toml_path.chmod(0o640)

        req = [flag for _, flag in SAFE_X86_EXTRA_CPU_FLAGS]
        changed, added = update_vm_toml_cpu_flags(vm_dir, req)
        assert changed is True
        assert added == ["+clflushopt", "+fsrm", "+rdpid", "+xsavec", "+xgetbv1"]

        updated_text = toml_path.read_text(encoding="utf-8")
        assert "# keep comment" in updated_text
        assert (toml_path.stat().st_mode & 0o777) == 0o640

        doc = tomllib.loads(updated_text)
        assert doc["q35"]["cpu_flags"] == (
            "+ssse3,+sse4.2,+popcnt,+avx,+aes,+xsave,+xsaveopt,"
            "+clflushopt,+fsrm,+rdpid,+xsavec,+xgetbv1,check"
        )
        assert doc["q35"]["disk_controller"] == "nvme"

        # Second call is a no-op
        changed2, added2 = update_vm_toml_cpu_flags(vm_dir, req)
        assert changed2 is False
        assert added2 == []

    def test_update_vm_toml_respects_existing_disabled_or_eq_flags_and_inserts_when_missing(
        self, tmp_path: Path
    ) -> None:
        vm_dir = tmp_path / "vm"
        vm_dir.mkdir()
        (vm_dir / "vm.toml").write_text(
            'name = "m"\nprofile = "q35-x86_64"\n[q35]\ncpu_flags = "-fsrm,rdpid=off,check"\n',
            encoding="utf-8",
        )
        changed, added = update_vm_toml_cpu_flags(vm_dir, ["+fsrm", "+rdpid", "+clflushopt"])
        assert changed is True
        assert added == ["+clflushopt"]

        # Missing cpu_flags key under [q35] seeds from DEFAULT_Q35_CPU_FLAGS (preserving check)
        vm_dir2 = tmp_path / "vm2"
        vm_dir2.mkdir()
        (vm_dir2 / "vm.toml").write_text(
            'name = "m2"\nprofile = "q35-x86_64"\n[q35]\ncpu_model = "Skylake"\n',
            encoding="utf-8",
        )
        # Asking only for a flag already in DEFAULT_Q35_CPU_FLAGS is a no-op
        assert update_vm_toml_cpu_flags(vm_dir2, ["+avx"]) == (False, [])

        changed3, added3 = update_vm_toml_cpu_flags(vm_dir2, ["+clflushopt"])
        assert changed3 is True
        assert added3 == ["+clflushopt"]
        doc2 = tomllib.loads((vm_dir2 / "vm.toml").read_text(encoding="utf-8"))
        assert doc2["q35"]["cpu_flags"] == (
            "+ssse3,+sse4.2,+popcnt,+avx,+aes,+xsave,+xsaveopt,+clflushopt,check"
        )
        assert DEFAULT_Q35_CPU_FLAGS.endswith(",check")

        # Explicitly empty cpu_flags = "" stays minimal (does NOT seed DEFAULT_Q35_CPU_FLAGS)
        vm_dir_empty = tmp_path / "vm_empty"
        vm_dir_empty.mkdir()
        (vm_dir_empty / "vm.toml").write_text(
            'name = "me"\nprofile = "q35-x86_64"\n[q35]\ncpu_flags = ""\n',
            encoding="utf-8",
        )
        changed_e, added_e = update_vm_toml_cpu_flags(vm_dir_empty, ["+clflushopt"])
        assert changed_e is True
        assert added_e == ["+clflushopt"]
        doc_empty = tomllib.loads((vm_dir_empty / "vm.toml").read_text(encoding="utf-8"))
        assert doc_empty["q35"]["cpu_flags"] == "+clflushopt"

        # Non-q35 VM is a no-op
        vm_dir3 = tmp_path / "vm3"
        vm_dir3.mkdir()
        (vm_dir3 / "vm.toml").write_text(_SAMPLE_VMAPPLE_TOML, encoding="utf-8")
        assert update_vm_toml_cpu_flags(vm_dir3, ["+clflushopt"]) == (False, [])

    def test_update_vm_toml_handles_multiline_strings_arrays_subtables_quoted_keys_and_validation(
        self, tmp_path: Path
    ) -> None:
        # 1. Multi-line strings, nested arrays, [q35.subtable], quoted header & quoted key
        vm_dir = tmp_path / "vm_complex"
        vm_dir.mkdir()
        complex_toml = (
            'name = "complex"\n'
            'profile = "q35-x86_64"\n'
            'notes = """\n'
            "[q35]\n"
            'cpu_flags = "+fake_in_multiline_basic"\n'
            '"""\n'
            "literal_notes = '''\n"
            "[q35]\n"
            'cpu_flags = "+fake_in_multiline_literal"\n'
            "'''\n"
            "extra_args = [\n"
            '  ["[q35]"],\n'
            "  \"cpu_flags = '+fake_in_array'\",\n"
            "]\n"
            '["q35"]\n'
            '"cpu_flags" = "+ssse3,check" # preserve\n'
            "[q35.subtable]\n"
            'cpu_flags = "+subtable_untouched"\n'
        )
        toml_path = vm_dir / "vm.toml"
        toml_path.write_text(complex_toml, encoding="utf-8")
        toml_path.chmod(0o600)

        changed, added = update_vm_toml_cpu_flags(vm_dir, ["+fsrm"])
        assert changed is True
        assert added == ["+fsrm"]
        updated = toml_path.read_text(encoding="utf-8")
        assert (toml_path.stat().st_mode & 0o777) == 0o600
        doc = tomllib.loads(updated)
        assert doc["q35"]["cpu_flags"] == "+ssse3,+fsrm,check"
        assert doc["q35"]["subtable"]["cpu_flags"] == "+subtable_untouched"
        assert "+fake_in_multiline_basic" in doc["notes"]
        assert "+fake_in_multiline_literal" in doc["literal_notes"]

        # 2. Bare string / bytes extra_flags rejected
        with pytest.raises(VmError, match="not a bare string or bytes"):
            update_vm_toml_cpu_flags(vm_dir, "+fsrm")
        with pytest.raises(VmError, match="not a bare string or bytes"):
            update_vm_toml_cpu_flags(vm_dir, b"+fsrm")  # type: ignore[arg-type]

        # 3. Malformed +fsrm=on rejected
        with pytest.raises(VmError, match="Invalid QEMU CPU flag token"):
            update_vm_toml_cpu_flags(vm_dir, ["+fsrm=on"])

        # 4. Symlinked vm.toml rejected via O_NOFOLLOW
        vm_sym = tmp_path / "vm_sym"
        vm_sym.mkdir()
        (vm_sym / "vm.toml").symlink_to(toml_path)
        with pytest.raises(VmError, match="Failed to read or parse"):
            update_vm_toml_cpu_flags(vm_sym, ["+rdpid"])


class TestOptimizeVm:
    def test_optimize_stopped_q35_vm_end_to_end(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims"))
        mgr = VmManager(paths)
        vm_dir = mgr.vm_dir("macos26")
        vm_dir.mkdir(parents=True)
        (vm_dir / "vm.toml").write_text(_SAMPLE_Q35_TOML, encoding="utf-8")
        (vm_dir / "disk.qcow2").write_bytes(b"qcow2")

        mounts = tmp_path / "mounts"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n", encoding="utf-8"
        )
        cpuinfo = tmp_path / "cpuinfo"
        cpuinfo.write_text("flags : clflushopt fsrm rdpid xsavec xgetbv1\n", encoding="utf-8")

        with (
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=False),
            patch(
                "simbox.optimize.orchestrator.set_btrfs_compression_none", return_value=True
            ) as mock_nocomp,
            patch.object(mgr, "set_vm_options", return_value="ok\n") as mock_set,
        ):
            report = optimize_vm(
                mgr,
                "macos26",
                cpus=4,
                memory_gb=8,
                disk_controller="virtio",
                mounts_path=mounts,
                cpuinfo_path=cpuinfo,
                proc_root=tmp_path / "proc",
            )

        assert report.ok is True
        assert report.running is False
        mock_nocomp.assert_called_once_with(vm_dir / "disk.qcow2")
        mock_set.assert_called_once_with(
            "macos26",
            cpus=4,
            memory_gb=8,
            disk_controller="virtio",
            log_level=OPTIMAL_REIMS_VGPU_LOG_LEVEL,
            env_vars={"MESA_SHADER_CACHE_MAX_SIZE": RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE},
        )
        statuses = {s.name: s.status for s in report.steps}
        assert statuses["btrfs_compression"] == "applied"
        assert statuses["vm_settings"] == "applied"
        assert statuses["cpuid_flags"] == "applied"
        assert statuses["vcpu_pinning"] == "skipped"

    def test_optimize_defrag_refuses_external_reflink_snapshots(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims"))
        mgr = VmManager(paths)
        vm_dir = mgr.vm_dir("macos27")
        vm_dir.mkdir(parents=True)
        (vm_dir / "vm.toml").write_text(_SAMPLE_VMAPPLE_TOML, encoding="utf-8")
        (vm_dir / "disk.img").write_bytes(b"raw")
        (vm_dir / "snapshots" / "clean" / "disks").mkdir(parents=True)
        (vm_dir / "snapshots" / "clean" / "disks" / "disk.img").write_bytes(b"reflink")

        mounts = tmp_path / "mounts"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n", encoding="utf-8"
        )

        with (
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=True),
            pytest.raises(VmError, match="reflink snapshots"),
        ):
            optimize_vm(
                mgr,
                "macos27",
                defrag=True,
                mounts_path=mounts,
                proc_root=tmp_path / "proc",
            )

    def test_optimize_defrag_checks_disk_space_and_runs_btrfs_defrag(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims"))
        mgr = VmManager(paths)
        vm_dir = mgr.vm_dir("macos27")
        vm_dir.mkdir(parents=True)
        (vm_dir / "vm.toml").write_text(_SAMPLE_VMAPPLE_TOML, encoding="utf-8")
        disk = vm_dir / "disk.img"
        disk.write_bytes(b"x" * 4096)

        mounts = tmp_path / "mounts"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n", encoding="utf-8"
        )

        low_disk = type("Usage", (), {"total": 10 * 1024**3, "used": 0, "free": 100 * 1024**2})()
        with (
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=True),
            patch("shutil.disk_usage", return_value=low_disk),
            pytest.raises(DiskSpaceError, match="Insufficient free disk space"),
        ):
            optimize_vm(
                mgr,
                "macos27",
                defrag=True,
                mounts_path=mounts,
                proc_root=tmp_path / "proc",
            )

        ample_disk = type("Usage", (), {"total": 100 * 1024**3, "used": 0, "free": 50 * 1024**3})()
        fake_ok = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
        with (
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=True),
            patch("shutil.disk_usage", return_value=ample_disk),
            patch("shutil.which", return_value="/usr/bin/btrfs"),
            patch("subprocess.run", return_value=fake_ok) as mock_run,
            patch.object(mgr, "set_vm_options", return_value="ok\n"),
        ):
            report = optimize_vm(
                mgr,
                "macos27",
                defrag=True,
                mounts_path=mounts,
                proc_root=tmp_path / "proc",
            )
        assert any(s.name == "btrfs_defrag" and s.status == "applied" for s in report.steps)
        assert mock_run.call_args.args[0] == [
            "/usr/bin/btrfs",
            "filesystem",
            "defragment",
            "--",
            str(disk),
        ]

    def test_optimize_running_vm_rejects_offline_flags_and_supports_live_pin_and_guest(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims"))
        mgr = VmManager(paths)
        vm_dir = mgr.vm_dir("macos26")
        vm_dir.mkdir(parents=True)
        (vm_dir / "vm.toml").write_text(_SAMPLE_Q35_TOML, encoding="utf-8")
        (vm_dir / "disk.qcow2").write_bytes(b"qcow2")
        pid_file = vm_dir / "qemu.pid"
        pid_file.write_text("6000\n", encoding="utf-8")

        proc_root = tmp_path / "proc"
        _make_fake_proc(proc_root, 6000, pidfile=pid_file)
        mounts = tmp_path / "mounts"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} ext4 rw 0 0\n", encoding="utf-8"
        )

        with pytest.raises(VmError, match="while VM 'macos26' is running"):
            optimize_vm(mgr, "macos26", cpus=4, mounts_path=mounts, proc_root=proc_root)

        with pytest.raises(VmError, match="--live-only"):
            optimize_vm(
                mgr,
                "macos26",
                cpus=4,
                live_only=True,
                mounts_path=mounts,
                proc_root=proc_root,
            )

        fake_pin = PinResult(
            vm_name="macos26",
            pid=6000,
            vcpu_pin_map={0: 0, 1: 1, 2: 2, 3: 3},
            other_threads_pinned=5,
            io_cpus=(4, 5, 6, 7),
        )
        ssh_cfg = SshConfig(host="127.0.0.1", port=2223, user="simbox")

        with (
            patch("simbox.optimize.orchestrator.pin_vm_threads", return_value=fake_pin),
            patch(
                "simbox.iphone.IphoneBridge.run_guest_script",
                return_value="=== simbox macOS debloat summary ===\nApplied (10):\n",
            ) as mock_guest,
        ):
            report = optimize_vm(
                mgr,
                "macos26",
                live_only=True,
                guest=True,
                sim_tune=False,
                ssh_config=ssh_cfg,
                mounts_path=mounts,
                proc_root=proc_root,
            )

        assert report.running is True
        assert report.pin_result == fake_pin
        statuses = {s.name: s.status for s in report.steps}
        assert statuses["vm_settings"] == "skipped"
        assert statuses["cpuid_flags"] == "skipped"
        assert statuses["vcpu_pinning"] == "applied"
        assert statuses["guest_optimize"] == "applied"
        assert mock_guest.call_args.kwargs["args"] == ["--no-sim-tune"]
        assert report.to_dict()["pin_result"]["pid"] == 6000

    def test_optimize_rejects_disk_controller_on_arm64_and_guest_when_stopped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims"))
        mgr = VmManager(paths)
        vm_dir = mgr.vm_dir("macos27")
        vm_dir.mkdir(parents=True)
        (vm_dir / "vm.toml").write_text(_SAMPLE_VMAPPLE_TOML, encoding="utf-8")

        with pytest.raises(VmError, match="only supported for q35-x86_64"):
            optimize_vm(mgr, "macos27", disk_controller="virtio", proc_root=tmp_path / "proc")

        with pytest.raises(VmError, match="--guest optimization requires"):
            optimize_vm(
                mgr,
                "macos27",
                guest=True,
                ssh_config=SshConfig(host="127.0.0.1", port=2222, user="simbox"),
                proc_root=tmp_path / "proc",
            )

    def test_optimize_defrag_space_guard_compressed_and_sparse_and_path_containment_and_race(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims"))
        mgr = VmManager(paths)
        vm_dir = mgr.vm_dir("macos27")
        vm_dir.mkdir(parents=True)
        (vm_dir / "vm.toml").write_text(_SAMPLE_VMAPPLE_TOML, encoding="utf-8")
        disk = vm_dir / "disk.img"
        disk.write_bytes(b"raw")
        mounts = tmp_path / "mounts"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n", encoding="utf-8"
        )

        gib = 1024**3
        real_lstat = os.lstat

        def _fake_stat(size_bytes: int, blocks_512: int) -> Any:
            return type(
                "FakeStat",
                (),
                {"st_mode": stat.S_IFREG | 0o644, "st_size": size_bytes, "st_blocks": blocks_512},
            )()

        # 1. Compressed full file (10 GiB allocated): needs 12 GiB free (11 GiB fails)
        def lstat_10gib(p: os.PathLike[str] | str) -> Any:
            if Path(p) == disk:
                return _fake_stat(10 * gib, (10 * gib) // 512)
            return real_lstat(p)

        usage_11gib = type("Usage", (), {"total": 100 * gib, "used": 89 * gib, "free": 11 * gib})()
        with (
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=True),
            patch("os.lstat", side_effect=lstat_10gib),
            patch("shutil.disk_usage", return_value=usage_11gib),
            pytest.raises(DiskSpaceError, match=r"need at least 12\.0 GiB"),
        ):
            optimize_vm(mgr, "macos27", defrag=True, mounts_path=mounts, proc_root=tmp_path / "p")

        # 2. Sparse file (100 GiB logical, 1 GiB allocated): needs 3 GiB free (3 GiB passes!)
        def lstat_sparse(p: os.PathLike[str] | str) -> Any:
            if Path(p) == disk:
                return _fake_stat(100 * gib, gib // 512)
            return real_lstat(p)

        usage_3gib = type("Usage", (), {"total": 100 * gib, "used": 97 * gib, "free": 3 * gib})()
        fake_ok = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
        with (
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=True),
            patch("os.lstat", side_effect=lstat_sparse),
            patch("shutil.disk_usage", return_value=usage_3gib),
            patch("shutil.which", return_value="/usr/bin/btrfs"),
            patch("subprocess.run", return_value=fake_ok),
            patch.object(mgr, "set_vm_options", return_value="ok\n"),
        ):
            rep_sparse = optimize_vm(
                mgr, "macos27", defrag=True, mounts_path=mounts, proc_root=tmp_path / "p"
            )
        assert any(s.name == "btrfs_defrag" and s.status == "applied" for s in rep_sparse.steps)

        # 3. Relative '..' in vm.toml disk path rejected
        (vm_dir / "vm.toml").write_text(
            'name = "macos27"\nprofile = "vmapple-arm64"\ndisk = "../outside.img"\n',
            encoding="utf-8",
        )
        with pytest.raises(VmError, match=r"containing '\.\.'"):
            optimize_vm(mgr, "macos27", mounts_path=mounts, proc_root=tmp_path / "p")

        # 4. External absolute disk refused by --defrag
        outside_disk = tmp_path / "outside.img"
        outside_disk.write_bytes(b"ext")
        (vm_dir / "vm.toml").write_text(
            f'name = "macos27"\nprofile = "vmapple-arm64"\ndisk = {_toml_str(outside_disk)}\n',
            encoding="utf-8",
        )
        with (
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=True),
            pytest.raises(VmError, match="outside VM directory"),
        ):
            optimize_vm(mgr, "macos27", defrag=True, mounts_path=mounts, proc_root=tmp_path / "p")

        # 5. Pre-defrag running-VM re-check blocks defrag if VM started mid-run
        (vm_dir / "vm.toml").write_text(_SAMPLE_VMAPPLE_TOML, encoding="utf-8")
        with (
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=True),
            patch("simbox.optimize.orchestrator.resolve_live_vm_pid", side_effect=[None, 7777]),
            patch("subprocess.run") as mock_sub,
            pytest.raises(VmError, match=r"Refusing to defragment .* is running"),
        ):
            optimize_vm(mgr, "macos27", defrag=True, mounts_path=mounts, proc_root=tmp_path / "p")
        mock_sub.assert_not_called()

    def test_optimize_edge_cases_absent_q35_already_optimal_detail_guest_flags_and_order(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims"))
        mgr = VmManager(paths)
        vm_dir = mgr.vm_dir("q35nohdr")
        vm_dir.mkdir(parents=True)
        (vm_dir / "vm.toml").write_text(
            'name = "q35nohdr"\nprofile = "q35-x86_64"\n'
            f'[logs]\nlevel = "{OPTIMAL_REIMS_VGPU_LOG_LEVEL}"\n'
            "[extra_env]\n"
            f'MESA_SHADER_CACHE_MAX_SIZE = "{RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE}"\n',
            encoding="utf-8",
        )
        mounts = tmp_path / "mounts"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} ext4 rw 0 0\n", encoding="utf-8"
        )
        cpuinfo = tmp_path / "cpuinfo"
        cpuinfo.write_text("flags : clflushopt\n", encoding="utf-8")

        # 1. Absent [q35] table reports cpuid_flags as "skipped" (not "already_optimal"),
        # and --keep-log-level reports only shader cache in already_optimal detail.
        rep1 = optimize_vm(
            mgr,
            "q35nohdr",
            tune_log_level=False,
            shader_cache=True,
            mounts_path=mounts,
            cpuinfo_path=cpuinfo,
            proc_root=tmp_path / "p",
        )
        steps1 = {s.name: s for s in rep1.steps}
        assert steps1["cpuid_flags"].status == "skipped"
        assert "No [q35] table" in steps1["cpuid_flags"].detail
        assert steps1["vm_settings"].status == "already_optimal"
        assert steps1["vm_settings"].detail == "Shader cache environment already optimal"

        # 2. --no-shader-cache reports only log level in already_optimal detail.
        rep2 = optimize_vm(
            mgr,
            "q35nohdr",
            tune_log_level=True,
            shader_cache=False,
            mounts_path=mounts,
            cpuinfo_path=cpuinfo,
            proc_root=tmp_path / "p",
        )
        steps2 = {s.name: s for s in rep2.steps}
        assert steps2["vm_settings"].detail == "Log level already optimal"

        # 3. Reject minimal_ui / sim_tune=False when guest=False
        with pytest.raises(VmError, match="--minimal-ui can only be used with --guest"):
            optimize_vm(mgr, "q35nohdr", minimal_ui=True, proc_root=tmp_path / "p")
        with pytest.raises(VmError, match="--no-sim-tune can only be used with --guest"):
            optimize_vm(mgr, "q35nohdr", sim_tune=False, proc_root=tmp_path / "p")

        # 4. Huge ints rejected cleanly without ValueError
        with pytest.raises(VmError, match="cpus must be an integer between 1 and"):
            optimize_vm(mgr, "q35nohdr", cpus=10**5000, proc_root=tmp_path / "p")
        with pytest.raises(VmError, match="memory_gb must be an integer between 1 and"):
            optimize_vm(mgr, "q35nohdr", memory_gb=10**5000, proc_root=tmp_path / "p")

        # 5. --disk-controller profile check runs BEFORE running-VM check
        arm_dir = mgr.vm_dir("armrun")
        arm_dir.mkdir(parents=True)
        (arm_dir / "vm.toml").write_text(_SAMPLE_VMAPPLE_TOML, encoding="utf-8")
        with (
            patch("simbox.optimize.orchestrator.resolve_live_vm_pid", return_value=4242),
            pytest.raises(VmError, match="only supported for q35-x86_64"),
        ):
            optimize_vm(mgr, "armrun", disk_controller="virtio", proc_root=tmp_path / "p")

        # 6. vm_dir.resolve() OSError translates cleanly into VmError
        real_resolve = Path.resolve

        def fail_vm_dir_resolve(self: Path, strict: bool = False) -> Path:
            if self == arm_dir:
                raise OSError("ELOOP resolving vm_dir")
            return real_resolve(self, strict=strict)

        with (
            patch.object(Path, "resolve", fail_vm_dir_resolve),
            pytest.raises(VmError, match="Cannot resolve VM directory"),
        ):
            optimize_vm(mgr, "armrun", proc_root=tmp_path / "p")

    def test_optimize_preserves_unstripped_disk_filename_and_vm_lifecycle_lock_guards_defrag(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims"))
        mgr = VmManager(paths)
        vm_dir = mgr.vm_dir("spacedisk")
        vm_dir.mkdir(parents=True)

        # 1. Exact configured disk filename with trailing space is preserved (never stripped)
        spaced_disk = vm_dir / "guest.img "
        stripped_disk = vm_dir / "guest.img"
        spaced_disk.write_bytes(b"real-disk")
        stripped_disk.write_bytes(b"other-file")
        (vm_dir / "vm.toml").write_text(
            'name = "spacedisk"\nprofile = "vmapple-arm64"\ndisk = "guest.img "\n'
            f'[logs]\nlevel = "{OPTIMAL_REIMS_VGPU_LOG_LEVEL}"\n'
            "[extra_env]\n"
            f'MESA_SHADER_CACHE_MAX_SIZE = "{RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE}"\n',
            encoding="utf-8",
        )
        mounts = tmp_path / "mounts"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n", encoding="utf-8"
        )

        with (
            patch(
                "simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=False
            ) as mock_detect,
            patch(
                "simbox.optimize.orchestrator.set_btrfs_compression_none", return_value=True
            ) as mock_nocomp,
        ):
            rep = optimize_vm(mgr, "spacedisk", mounts_path=mounts, proc_root=tmp_path / "p")
        assert rep.ok is True
        mock_detect.assert_called_once_with(spaced_disk)
        mock_nocomp.assert_called_once_with(spaced_disk)

        # 2. Active vm_lifecycle_lock blocks concurrent --defrag immediately
        with (
            vm_lifecycle_lock(vm_dir, action="start VM 'spacedisk'"),
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=True),
            patch("subprocess.run") as mock_sub,
            pytest.raises(VmError, match="another VM lifecycle operation"),
        ):
            optimize_vm(
                mgr,
                "spacedisk",
                defrag=True,
                mounts_path=mounts,
                proc_root=tmp_path / "p",
            )
        mock_sub.assert_not_called()

        # 3. Symlinked .simbox-vm.lock is rejected via O_NOFOLLOW
        lock_file = vm_dir / ".simbox-vm.lock"
        lock_file.unlink()
        target = tmp_path / "outside.lock"
        target.write_text("", encoding="utf-8")
        lock_file.symlink_to(target)
        with (
            pytest.raises(VmError, match="Failed to acquire VM lifecycle lock"),
            vm_lifecycle_lock(vm_dir, action="defragment VM 'spacedisk'"),
        ):
            pass
        lock_file.unlink()

        # 4. Lock mode is 0600 on creation
        with vm_lifecycle_lock(vm_dir, action="test"):
            assert (lock_file.stat().st_mode & 0o777) == 0o600


class TestWave3Arm64Optimize:
    def test_vmapple_optimizes_aux_and_trimmed_on_btrfs_and_warns_high_cpus(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims"))
        mgr = VmManager(paths)
        vm_dir = mgr.vm_dir("macos27")
        vm_dir.mkdir(parents=True)

        disk = vm_dir / "disk.img"
        aux = vm_dir / "aux.img"
        aux_trimmed = vm_dir / "aux.img.trimmed"
        disk.write_bytes(b"disk")
        aux.write_bytes(b"aux")
        aux_trimmed.write_bytes(b"aux-trimmed")
        (vm_dir / "vm.toml").write_text(
            'name = "macos27"\nprofile = "vmapple-arm64"\ncpus = 8\nmemory_mib = 8192\n'
            'disk = "disk.img"\n'
            f'[logs]\nlevel = "{OPTIMAL_REIMS_VGPU_LOG_LEVEL}"\n'
            "[extra_env]\n"
            f'MESA_SHADER_CACHE_MAX_SIZE = "{RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE}"\n'
            '[vmapple]\naux = "aux.img"\n',
            encoding="utf-8",
        )
        mounts = tmp_path / "mounts"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n", encoding="utf-8"
        )

        nocomp_calls: list[Path] = []

        def fake_set_nocomp(p: Path) -> bool:
            nocomp_calls.append(p)
            return True

        with (
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=False),
            patch(
                "simbox.optimize.orchestrator.set_btrfs_compression_none",
                side_effect=fake_set_nocomp,
            ),
        ):
            report = optimize_vm(mgr, "macos27", mounts_path=mounts, proc_root=tmp_path / "p")

        assert report.ok is True
        assert nocomp_calls == [disk, aux, aux_trimmed]
        step_map = {s.name: s for s in report.steps}
        assert step_map["btrfs_aux_compression"].status == "applied"
        assert "aux.img" in step_map["btrfs_aux_compression"].detail
        assert "aux.img.trimmed" in step_map["btrfs_aux_compression"].detail
        assert any(
            "simbox vm optimize macos27 --cpus 4" in note and "MTTCG" in note
            for note in report.notes
        )

        # When --cpus 4 is passed, effective_cpus == 4 -> no >4 vCPUs warning note
        with (
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=True),
            patch.object(VmManager, "set_vm_options", return_value="ok"),
        ):
            report_4 = optimize_vm(
                mgr, "macos27", cpus=4, mounts_path=mounts, proc_root=tmp_path / "p"
            )
        assert not any("MTTCG" in note for note in report_4.notes)
        step_map_4 = {s.name: s for s in report_4.steps}
        assert step_map_4["btrfs_aux_compression"].status == "already_optimal"

        # On native aarch64 host, >4 vCPUs warning is not emitted
        with (
            patch("platform.machine", return_value="aarch64"),
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=True),
        ):
            report_arm = optimize_vm(mgr, "macos27", mounts_path=mounts, proc_root=tmp_path / "p")
        assert not any("MTTCG" in note for note in report_arm.notes)

    def test_vmapple_aux_path_containment_and_symlink_guards(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims"))
        mgr = VmManager(paths)
        vm_dir = mgr.vm_dir("secarm")
        vm_dir.mkdir(parents=True)
        (vm_dir / "disk.img").write_bytes(b"disk")
        mounts = tmp_path / "mounts"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n", encoding="utf-8"
        )

        # 1. Control chars in [vmapple].aux rejected
        (vm_dir / "vm.toml").write_text(
            'name = "secarm"\nprofile = "vmapple-arm64"\ndisk = "disk.img"\n'
            '[vmapple]\naux = "aux\\n.img"\n',
            encoding="utf-8",
        )
        with pytest.raises(VmError, match="Invalid aux path"):
            optimize_vm(mgr, "secarm", mounts_path=mounts, proc_root=tmp_path / "p")

        # 2. Parent traversal '..' in [vmapple].aux rejected
        (vm_dir / "vm.toml").write_text(
            'name = "secarm"\nprofile = "vmapple-arm64"\ndisk = "disk.img"\n'
            '[vmapple]\naux = "../outside.img"\n',
            encoding="utf-8",
        )
        with pytest.raises(VmError, match=r"containing '\.\.'"):
            optimize_vm(mgr, "secarm", mounts_path=mounts, proc_root=tmp_path / "p")

        # 3. Symlink at aux.img escaping VM directory rejected
        outside = tmp_path / "outside-aux.img"
        outside.write_bytes(b"secret")
        (vm_dir / "aux.img").symlink_to(outside)
        (vm_dir / "vm.toml").write_text(
            'name = "secarm"\nprofile = "vmapple-arm64"\ndisk = "disk.img"\n'
            '[vmapple]\naux = "aux.img"\n',
            encoding="utf-8",
        )
        with pytest.raises(VmError, match="escaping VM directory"):
            optimize_vm(mgr, "secarm", mounts_path=mounts, proc_root=tmp_path / "p")
        (vm_dir / "aux.img").unlink()

        # 4. Symlink at aux.img.trimmed escaping VM directory is refused in btrfs_aux_compression
        #    WITHOUT blocking aux.img tuning or --cpus 4 (report.ok is False).
        (vm_dir / "aux.img").write_bytes(b"aux")
        (vm_dir / "aux.img.trimmed").symlink_to(outside)
        escape_targets: list[Path] = []
        with (
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=False),
            patch(
                "simbox.optimize.orchestrator.set_btrfs_compression_none",
                side_effect=lambda p: escape_targets.append(p) or True,
            ),
            patch.object(VmManager, "set_vm_options", return_value="ok") as mock_escape_opts,
        ):
            rep_escape = optimize_vm(
                mgr, "secarm", cpus=4, mounts_path=mounts, proc_root=tmp_path / "p"
            )
        assert rep_escape.ok is False
        assert escape_targets == [vm_dir / "disk.img", vm_dir / "aux.img"]
        mock_escape_opts.assert_called_once_with(
            "secarm",
            cpus=4,
            memory_gb=None,
            disk_controller=None,
            log_level=OPTIMAL_REIMS_VGPU_LOG_LEVEL,
            env_vars={"MESA_SHADER_CACHE_MAX_SIZE": RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE},
        )
        esc_steps = {s.name: s for s in rep_escape.steps}
        assert esc_steps["btrfs_aux_compression"].status == "failed"
        assert "aux.img.trimmed" in esc_steps["btrfs_aux_compression"].detail
        assert "escaping VM directory" in esc_steps["btrfs_aux_compression"].detail
        assert "applied: aux.img" in esc_steps["btrfs_aux_compression"].detail
        assert esc_steps["vm_settings"].status == "applied"
        assert "cpus=4" in esc_steps["vm_settings"].detail
        assert any("aux.img.trimmed" in note for note in rep_escape.notes)
        (vm_dir / "aux.img.trimmed").unlink()

        # 5. In-dir symlink at aux.img.trimmed is skipped (not passed to set_btrfs_compression_none)
        (vm_dir / "aux.img.trimmed").symlink_to(vm_dir / "aux.img")
        set_targets: list[Path] = []
        with (
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=False),
            patch(
                "simbox.optimize.orchestrator.set_btrfs_compression_none",
                side_effect=lambda p: set_targets.append(p) or True,
            ),
            patch.object(VmManager, "set_vm_options", return_value="ok"),
        ):
            optimize_vm(mgr, "secarm", mounts_path=mounts, proc_root=tmp_path / "p")
        assert set_targets == [vm_dir / "disk.img", vm_dir / "aux.img"]

    def test_vmapple_empty_leaf_paths_bool_cpus_and_live_only_warning(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims"))
        mgr = VmManager(paths)
        vm_dir = mgr.vm_dir("edgearm")
        vm_dir.mkdir(parents=True)
        (vm_dir / "disk.img").write_bytes(b"disk")
        mounts = tmp_path / "mounts"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} ext4 rw 0 0\n", encoding="utf-8"
        )

        # 1. Empty leaf names ("/", "///", ".", "./") and trailing directory separators
        #    ("aux.img/", "disk.img/") in [vmapple].aux and disk are rejected cleanly
        for bad_aux in ("/", "///", ".", "./", "aux.img/", "/tmp/aux.img/"):
            (vm_dir / "vm.toml").write_text(
                'name = "edgearm"\nprofile = "vmapple-arm64"\ndisk = "disk.img"\n'
                f"[vmapple]\naux = {_toml_str(bad_aux)}\n",
                encoding="utf-8",
            )
            with pytest.raises(VmError, match="Invalid aux path"):
                optimize_vm(mgr, "edgearm", mounts_path=mounts, proc_root=tmp_path / "p")

        for bad_disk in ("/", ".", "disk.img/", "/tmp/disk.img/"):
            (vm_dir / "vm.toml").write_text(
                f'name = "edgearm"\nprofile = "vmapple-arm64"\ndisk = {_toml_str(bad_disk)}\n',
                encoding="utf-8",
            )
            with pytest.raises(VmError, match="Invalid disk path"):
                optimize_vm(mgr, "edgearm", mounts_path=mounts, proc_root=tmp_path / "p")

        # Filenames with a trailing space (not a directory separator) remain valid
        trailing_space_aux = vm_dir / "aux.img "
        trailing_space_aux.write_bytes(b"aux-space")
        (vm_dir / "vm.toml").write_text(
            'name = "edgearm"\nprofile = "vmapple-arm64"\ncpus = 4\ndisk = "disk.img"\n'
            f"[vmapple]\naux = {_toml_str('aux.img ')}\n",
            encoding="utf-8",
        )
        with patch("platform.machine", return_value="x86_64"):
            rep_space_aux = optimize_vm(
                mgr, "edgearm", live_only=True, mounts_path=mounts, proc_root=tmp_path / "p"
            )
        assert rep_space_aux.ok is True
        trailing_space_aux.unlink()

        # Relative symlink resolving to vm_dir itself is rejected
        (vm_dir / "selflink").symlink_to(vm_dir)
        (vm_dir / "vm.toml").write_text(
            'name = "edgearm"\nprofile = "vmapple-arm64"\ndisk = "disk.img"\n'
            '[vmapple]\naux = "selflink"\n',
            encoding="utf-8",
        )
        with pytest.raises(VmError, match="resolves to the VM directory"):
            optimize_vm(mgr, "edgearm", mounts_path=mounts, proc_root=tmp_path / "p")
        (vm_dir / "selflink").unlink()

        # 2. cpus = true (bool) in vm.toml does not crash or emit false >4 vCPUs warning
        (vm_dir / "vm.toml").write_text(
            'name = "edgearm"\nprofile = "vmapple-arm64"\ncpus = true\ndisk = "disk.img"\n'
            f'[logs]\nlevel = "{OPTIMAL_REIMS_VGPU_LOG_LEVEL}"\n'
            "[extra_env]\n"
            f'MESA_SHADER_CACHE_MAX_SIZE = "{RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE}"\n',
            encoding="utf-8",
        )
        with patch("platform.machine", return_value="x86_64"):
            rep_bool = optimize_vm(mgr, "edgearm", mounts_path=mounts, proc_root=tmp_path / "p")
        assert rep_bool.ok is True
        assert not any("MTTCG" in note for note in rep_bool.notes)

        # 3. live_only=True with cpus = 8 skips offline settings and still emits >4 vCPUs note
        (vm_dir / "vm.toml").write_text(
            'name = "edgearm"\nprofile = "vmapple-arm64"\ncpus = 8\ndisk = "disk.img"\n',
            encoding="utf-8",
        )
        with patch("platform.machine", return_value="x86_64"):
            rep_live = optimize_vm(
                mgr, "edgearm", live_only=True, mounts_path=mounts, proc_root=tmp_path / "p"
            )
        assert rep_live.ok is True
        step_map = {s.name: s for s in rep_live.steps}
        assert step_map["vm_settings"].status == "skipped"
        assert any("8 vCPUs" in note and "MTTCG" in note for note in rep_live.notes)

    def test_vmapple_aux_compression_failure_does_not_block_cpus_or_subsequent_steps(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims"))
        mgr = VmManager(paths)
        vm_dir = mgr.vm_dir("auxfail")
        vm_dir.mkdir(parents=True)

        disk = vm_dir / "disk.img"
        aux = vm_dir / "aux.img"
        aux_trimmed = vm_dir / "aux.img.trimmed"
        disk.write_bytes(b"disk")
        aux.write_bytes(b"aux")
        aux_trimmed.write_bytes(b"aux-trimmed")
        (vm_dir / "vm.toml").write_text(
            'name = "auxfail"\nprofile = "vmapple-arm64"\ncpus = 8\nmemory_mib = 8192\n'
            'disk = "disk.img"\n'
            f'[logs]\nlevel = "{OPTIMAL_REIMS_VGPU_LOG_LEVEL}"\n'
            "[extra_env]\n"
            f'MESA_SHADER_CACHE_MAX_SIZE = "{RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE}"\n'
            '[vmapple]\naux = "aux.img"\n',
            encoding="utf-8",
        )
        mounts = tmp_path / "mounts"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n", encoding="utf-8"
        )

        def partial_aux_nocomp(p: Path) -> bool:
            if p == aux_trimmed:
                raise VmError(f"btrfs property set failed for {p}: permission denied")
            return True

        with (
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=False),
            patch(
                "simbox.optimize.orchestrator.set_btrfs_compression_none",
                side_effect=partial_aux_nocomp,
            ),
            patch.object(VmManager, "set_vm_options", return_value="ok") as mock_set_opts,
        ):
            report = optimize_vm(
                mgr, "auxfail", cpus=4, mounts_path=mounts, proc_root=tmp_path / "p"
            )

        # --cpus 4 MUST still have been applied despite aux.img.trimmed failing
        mock_set_opts.assert_called_once_with(
            "auxfail",
            cpus=4,
            memory_gb=None,
            disk_controller=None,
            log_level=None,
            env_vars=None,
        )
        step_map = {s.name: s for s in report.steps}
        assert step_map["btrfs_compression"].status == "applied"
        assert step_map["btrfs_aux_compression"].status == "failed"
        assert "aux.img.trimmed" in step_map["btrfs_aux_compression"].detail
        assert "permission denied" in step_map["btrfs_aux_compression"].detail
        assert "applied: aux.img" in step_map["btrfs_aux_compression"].detail
        assert step_map["vm_settings"].status == "applied"
        assert "cpus=4" in step_map["vm_settings"].detail
        assert report.ok is False
        assert any("aux.img.trimmed" in note for note in report.notes)

        # Reverse order: aux.img raises OSError; aux.img.trimmed + --cpus 4 STILL succeed
        def first_aux_oserror(p: Path) -> bool:
            if p == aux:
                raise OSError("EACCES on aux.img")
            return True

        with (
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=False),
            patch(
                "simbox.optimize.orchestrator.set_btrfs_compression_none",
                side_effect=first_aux_oserror,
            ),
            patch.object(VmManager, "set_vm_options", return_value="ok") as mock_set_opts_rev,
        ):
            report_rev = optimize_vm(
                mgr, "auxfail", cpus=4, mounts_path=mounts, proc_root=tmp_path / "p"
            )

        mock_set_opts_rev.assert_called_once_with(
            "auxfail",
            cpus=4,
            memory_gb=None,
            disk_controller=None,
            log_level=None,
            env_vars=None,
        )
        step_map_rev = {s.name: s for s in report_rev.steps}
        assert step_map_rev["btrfs_compression"].status == "applied"
        assert step_map_rev["btrfs_aux_compression"].status == "failed"
        assert "aux.img (EACCES on aux.img)" in step_map_rev["btrfs_aux_compression"].detail
        assert "applied: aux.img.trimmed" in step_map_rev["btrfs_aux_compression"].detail
        assert step_map_rev["vm_settings"].status == "applied"
        assert "cpus=4" in step_map_rev["vm_settings"].detail
        assert report_rev.ok is False
        assert any("aux.img (EACCES on aux.img)" in note for note in report_rev.notes)

    def test_vmapple_pre_first_boot_missing_trimmed_aux_reports_deferred_note(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims"))
        mgr = VmManager(paths)
        vm_dir = mgr.vm_dir("fresh27")
        vm_dir.mkdir(parents=True)

        disk = vm_dir / "disk.img"
        aux = vm_dir / "aux.img"
        disk.write_bytes(b"disk")
        aux.write_bytes(b"aux")
        # aux.img.trimmed intentionally absent (pre-first-boot VM)
        (vm_dir / "vm.toml").write_text(
            'name = "fresh27"\nprofile = "vmapple-arm64"\ncpus = 4\nmemory_mib = 8192\n'
            'disk = "disk.img"\n'
            f'[logs]\nlevel = "{OPTIMAL_REIMS_VGPU_LOG_LEVEL}"\n'
            "[extra_env]\n"
            f'MESA_SHADER_CACHE_MAX_SIZE = "{RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE}"\n'
            '[vmapple]\naux = "aux.img"\n',
            encoding="utf-8",
        )
        mounts = tmp_path / "mounts"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n", encoding="utf-8"
        )

        applied_paths: list[Path] = []
        with (
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=False),
            patch(
                "simbox.optimize.orchestrator.set_btrfs_compression_none",
                side_effect=lambda p: applied_paths.append(p) or True,
            ),
        ):
            report_applied = optimize_vm(
                mgr, "fresh27", mounts_path=mounts, proc_root=tmp_path / "p"
            )

        assert report_applied.ok is True
        assert applied_paths == [disk, aux]
        step_applied = {s.name: s for s in report_applied.steps}["btrfs_aux_compression"]
        assert step_applied.status == "applied"
        assert "aux.img.trimmed not yet created; rerun after first start" in step_applied.detail
        assert any(
            "aux.img.trimmed does not exist yet" in note
            and "simbox vm optimize fresh27" in note
            and "after first start" in note
            for note in report_applied.notes
        )

        # Already-optimal aux.img with absent aux.img.trimmed also reports deferred note
        with (
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=True),
        ):
            report_opt = optimize_vm(mgr, "fresh27", mounts_path=mounts, proc_root=tmp_path / "p")

        assert report_opt.ok is True
        step_opt = {s.name: s for s in report_opt.steps}["btrfs_aux_compression"]
        assert step_opt.status == "already_optimal"
        assert "aux.img.trimmed not yet created; rerun after first start" in step_opt.detail
        assert any(
            "aux.img.trimmed does not exist yet" in note and "simbox vm optimize fresh27" in note
            for note in report_opt.notes
        )

        # Non-btrfs aux.img with missing aux.img.trimmed emits neither btrfs_aux_compression
        # nor deferred btrfs rerun advice.
        ext4_mounts = tmp_path / "mounts_ext4"
        ext4_mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} ext4 rw 0 0\n",
            encoding="utf-8",
        )
        with patch("platform.machine", return_value="x86_64"):
            report_ext4 = optimize_vm(
                mgr, "fresh27", mounts_path=ext4_mounts, proc_root=tmp_path / "p"
            )
        assert report_ext4.ok is True
        assert all(s.name != "btrfs_aux_compression" for s in report_ext4.steps)
        assert not any("aux.img.trimmed" in note for note in report_ext4.notes)

    def test_vmapple_trimmed_aux_symlink_loop_dangling_escape_fifo_and_lstat_permission_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims"))
        mgr = VmManager(paths)
        vm_dir = mgr.vm_dir("trimedge")
        vm_dir.mkdir(parents=True)

        disk = vm_dir / "disk.img"
        aux = vm_dir / "aux.img"
        trimmed = vm_dir / "aux.img.trimmed"
        disk.write_bytes(b"disk")
        aux.write_bytes(b"aux")
        (vm_dir / "vm.toml").write_text(
            'name = "trimedge"\nprofile = "vmapple-arm64"\ncpus = 8\nmemory_mib = 8192\n'
            'disk = "disk.img"\n'
            f'[logs]\nlevel = "{OPTIMAL_REIMS_VGPU_LOG_LEVEL}"\n'
            "[extra_env]\n"
            f'MESA_SHADER_CACHE_MAX_SIZE = "{RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE}"\n'
            '[vmapple]\naux = "aux.img"\n',
            encoding="utf-8",
        )
        mounts = tmp_path / "mounts"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n", encoding="utf-8"
        )

        # 1. Self-loop symlink at aux.img.trimmed is caught (ELOOP) and recorded in aux_failed
        trimmed.symlink_to(trimmed)
        loop_targets: list[Path] = []
        with (
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=False),
            patch(
                "simbox.optimize.orchestrator.set_btrfs_compression_none",
                side_effect=lambda p: loop_targets.append(p) or True,
            ),
            patch.object(VmManager, "set_vm_options", return_value="ok") as mock_loop_opts,
        ):
            rep_loop = optimize_vm(
                mgr, "trimedge", cpus=4, mounts_path=mounts, proc_root=tmp_path / "p"
            )
        assert rep_loop.ok is False
        assert loop_targets == [disk, aux]
        mock_loop_opts.assert_called_once()
        loop_steps = {s.name: s for s in rep_loop.steps}
        assert loop_steps["btrfs_aux_compression"].status == "failed"
        assert "cannot resolve symlink" in loop_steps["btrfs_aux_compression"].detail
        assert "aux.img.trimmed" in loop_steps["btrfs_aux_compression"].detail
        assert loop_steps["vm_settings"].status == "applied"
        trimmed.unlink()

        # 2. Dangling escaping symlink at aux.img.trimmed is refused and recorded in aux_failed
        trimmed.symlink_to(tmp_path / "does-not-exist-outside.img")
        dangling_targets: list[Path] = []
        with (
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=False),
            patch(
                "simbox.optimize.orchestrator.set_btrfs_compression_none",
                side_effect=lambda p: dangling_targets.append(p) or True,
            ),
            patch.object(VmManager, "set_vm_options", return_value="ok") as mock_dangling_opts,
        ):
            rep_dangling = optimize_vm(
                mgr, "trimedge", cpus=4, mounts_path=mounts, proc_root=tmp_path / "p"
            )
        assert rep_dangling.ok is False
        assert dangling_targets == [disk, aux]
        mock_dangling_opts.assert_called_once()
        dangling_steps = {s.name: s for s in rep_dangling.steps}
        assert dangling_steps["btrfs_aux_compression"].status == "failed"
        assert "escaping VM directory" in dangling_steps["btrfs_aux_compression"].detail
        assert dangling_steps["vm_settings"].status == "applied"
        trimmed.unlink()

        # 3. FIFO at aux.img.trimmed is skipped cleanly without blocking
        os.mkfifo(trimmed)
        fifo_targets: list[Path] = []
        with (
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=False),
            patch(
                "simbox.optimize.orchestrator.set_btrfs_compression_none",
                side_effect=lambda p: fifo_targets.append(p) or True,
            ),
            patch.object(VmManager, "set_vm_options", return_value="ok"),
        ):
            rep_fifo = optimize_vm(
                mgr, "trimedge", cpus=4, mounts_path=mounts, proc_root=tmp_path / "p"
            )
        assert rep_fifo.ok is True
        assert fifo_targets == [disk, aux]
        fifo_steps = {s.name: s for s in rep_fifo.steps}
        assert fifo_steps["btrfs_aux_compression"].status == "applied"
        trimmed.unlink()

        # 4. PermissionError on os.lstat(trimmed_candidate) is recorded in aux_failed while
        #    --cpus 4 still runs (report.ok is False).
        real_lstat = os.lstat

        def flaky_lstat(path: object, *args: object, **kwargs: object) -> os.stat_result:
            if Path(os.fspath(path)) == trimmed:  # type: ignore[arg-type]
                raise PermissionError(13, "Permission denied", str(trimmed))
            return real_lstat(path, *args, **kwargs)  # type: ignore[arg-type]

        perm_targets: list[Path] = []
        with (
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=False),
            patch(
                "simbox.optimize.orchestrator.set_btrfs_compression_none",
                side_effect=lambda p: perm_targets.append(p) or True,
            ),
            patch("os.lstat", side_effect=flaky_lstat),
            patch.object(VmManager, "set_vm_options", return_value="ok") as mock_perm_opts,
        ):
            rep_perm = optimize_vm(
                mgr, "trimedge", cpus=4, mounts_path=mounts, proc_root=tmp_path / "p"
            )
        assert rep_perm.ok is False
        assert perm_targets == [disk, aux]
        mock_perm_opts.assert_called_once_with(
            "trimedge",
            cpus=4,
            memory_gb=None,
            disk_controller=None,
            log_level=None,
            env_vars=None,
        )
        perm_steps = {s.name: s for s in rep_perm.steps}
        assert perm_steps["btrfs_aux_compression"].status == "failed"
        assert "aux.img.trimmed" in perm_steps["btrfs_aux_compression"].detail
        assert "Permission denied" in perm_steps["btrfs_aux_compression"].detail
        assert perm_steps["vm_settings"].status == "applied"
        assert "cpus=4" in perm_steps["vm_settings"].detail

    def test_vmapple_trimmed_aux_runtimeerror_loop_ancestor_escape_and_oversized_cpus(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox r3")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims r3"))
        mgr = VmManager(paths)

        mounts = tmp_path / "mounts"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n", encoding="utf-8"
        )

        # 1. Python 3.12 RuntimeError("Symlink loop ...") during resolve() on aux.img.trimmed
        #    is caught into aux_failed without blocking --cpus 4.
        vm_loop = mgr.vm_dir("py312loop")
        vm_loop.mkdir(parents=True)
        disk_loop = vm_loop / "disk.img"
        aux_loop = vm_loop / "aux.img"
        trimmed_loop = vm_loop / "aux.img.trimmed"
        disk_loop.write_bytes(b"disk")
        aux_loop.write_bytes(b"aux")
        trimmed_loop.symlink_to(aux_loop)
        (vm_loop / "vm.toml").write_text(
            'name = "py312loop"\nprofile = "vmapple-arm64"\ncpus = 8\nmemory_mib = 8192\n'
            'disk = "disk.img"\n'
            f'[logs]\nlevel = "{OPTIMAL_REIMS_VGPU_LOG_LEVEL}"\n'
            "[extra_env]\n"
            f'MESA_SHADER_CACHE_MAX_SIZE = "{RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE}"\n'
            '[vmapple]\naux = "aux.img"\n',
            encoding="utf-8",
        )

        real_resolve = Path.resolve

        def py312_resolve(self: Path, strict: bool = False) -> Path:
            if self == trimmed_loop:
                raise RuntimeError(f"Symlink loop from {self}")
            return real_resolve(self, strict=strict)

        loop_targets: list[Path] = []
        with (
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=False),
            patch(
                "simbox.optimize.orchestrator.set_btrfs_compression_none",
                side_effect=lambda p: loop_targets.append(p) or True,
            ),
            patch.object(Path, "resolve", py312_resolve),
            patch.object(VmManager, "set_vm_options", return_value="ok") as mock_loop_opts,
        ):
            rep_rt = optimize_vm(
                mgr, "py312loop", cpus=4, mounts_path=mounts, proc_root=tmp_path / "p"
            )
        assert rep_rt.ok is False
        assert loop_targets == [disk_loop, aux_loop]
        mock_loop_opts.assert_called_once()
        rt_steps = {s.name: s for s in rep_rt.steps}
        assert rt_steps["btrfs_aux_compression"].status == "failed"
        assert "cannot resolve symlink" in rt_steps["btrfs_aux_compression"].detail
        assert rt_steps["vm_settings"].status == "applied"
        assert "cpus=4" in rt_steps["vm_settings"].detail

        # 2. Ancestor-symlink escape on relative aux path:
        #    vm_dir/sub -> outside_dir, outside_dir/aux.img -> vm_dir/real_aux.img,
        #    outside_dir/aux.img.trimmed is a regular file outside vm_dir -> MUST be rejected
        #    upfront by _resolve_vm_toml_file_path() without writing to outside_trimmed!
        vm_anc = mgr.vm_dir("ancescape")
        vm_anc.mkdir(parents=True)
        outside_dir = tmp_path / "outside_aux_dir"
        outside_dir.mkdir()
        disk_anc = vm_anc / "disk.img"
        real_aux = vm_anc / "real_aux.img"
        outside_trimmed = outside_dir / "aux.img.trimmed"
        disk_anc.write_bytes(b"disk")
        real_aux.write_bytes(b"real-aux")
        outside_trimmed.write_bytes(b"outside-secret")
        (outside_dir / "aux.img").symlink_to(real_aux)
        (vm_anc / "sub").symlink_to(outside_dir)
        (vm_anc / "vm.toml").write_text(
            'name = "ancescape"\nprofile = "vmapple-arm64"\ncpus = 8\nmemory_mib = 8192\n'
            'disk = "disk.img"\n'
            f'[logs]\nlevel = "{OPTIMAL_REIMS_VGPU_LOG_LEVEL}"\n'
            "[extra_env]\n"
            f'MESA_SHADER_CACHE_MAX_SIZE = "{RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE}"\n'
            '[vmapple]\naux = "sub/aux.img"\n',
            encoding="utf-8",
        )

        anc_targets: list[Path] = []
        with (
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=False),
            patch(
                "simbox.optimize.orchestrator.set_btrfs_compression_none",
                side_effect=lambda p: anc_targets.append(p) or True,
            ),
            pytest.raises(VmError, match="ancestor escaping VM directory"),
        ):
            optimize_vm(mgr, "ancescape", cpus=4, mounts_path=mounts, proc_root=tmp_path / "p")
        assert anc_targets == []
        assert outside_trimmed not in anc_targets

        # 2b. Defense-in-depth: if an in-dir subdirectory is swapped to an escaping symlink
        #     after _resolve_vm_toml_file_path() succeeds, trimmed_candidate still refuses it
        #     without blocking --cpus 4.
        vm_swap = mgr.vm_dir("ancswap")
        vm_swap.mkdir(parents=True)
        swap_sub = vm_swap / "sub"
        swap_sub.mkdir()
        disk_swap = vm_swap / "disk.img"
        aux_swap = swap_sub / "aux.img"
        disk_swap.write_bytes(b"disk")
        aux_swap.write_bytes(b"aux")
        (vm_swap / "vm.toml").write_text(
            'name = "ancswap"\nprofile = "vmapple-arm64"\ncpus = 8\nmemory_mib = 8192\n'
            'disk = "disk.img"\n'
            f'[logs]\nlevel = "{OPTIMAL_REIMS_VGPU_LOG_LEVEL}"\n'
            "[extra_env]\n"
            f'MESA_SHADER_CACHE_MAX_SIZE = "{RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE}"\n'
            '[vmapple]\naux = "sub/aux.img"\n',
            encoding="utf-8",
        )
        swap_targets: list[Path] = []
        expected_disk_swap = disk_swap.resolve()
        expected_aux_swap = aux_swap.resolve()

        def swap_sub_after_aux(p: Path) -> bool:
            swap_targets.append(p)
            if p == expected_aux_swap:
                aux_swap.unlink()
                swap_sub.rmdir()
                swap_sub.symlink_to(outside_dir)
            return True

        with (
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=False),
            patch(
                "simbox.optimize.orchestrator.set_btrfs_compression_none",
                side_effect=swap_sub_after_aux,
            ),
            patch.object(VmManager, "set_vm_options", return_value="ok") as mock_swap_opts,
        ):
            rep_swap = optimize_vm(
                mgr, "ancswap", cpus=4, mounts_path=mounts, proc_root=tmp_path / "p"
            )
        assert rep_swap.ok is False
        assert swap_targets == [expected_disk_swap, expected_aux_swap]
        assert outside_trimmed not in swap_targets
        mock_swap_opts.assert_called_once()
        swap_steps = {s.name: s for s in rep_swap.steps}
        assert swap_steps["btrfs_aux_compression"].status == "failed"
        assert "escaping VM directory" in swap_steps["btrfs_aux_compression"].detail
        assert swap_steps["vm_settings"].status == "applied"
        assert "cpus=4" in swap_steps["vm_settings"].detail

        # 2c. Absolute paths ending in /.. or /. (or .. / .) are rejected cleanly so they
        #     never construct bogus sibling .trimmed paths.
        for bad_abs in ("/a/b/..", "/a/b/.", "/a/b/../", "/a/b/./", "/..", "/."):
            (vm_anc / "vm.toml").write_text(
                'name = "ancescape"\nprofile = "vmapple-arm64"\ncpus = 4\ndisk = "disk.img"\n'
                f"[vmapple]\naux = {_toml_str(bad_abs)}\n",
                encoding="utf-8",
            )
            with pytest.raises(VmError, match="Invalid aux path"):
                optimize_vm(mgr, "ancescape", mounts_path=mounts, proc_root=tmp_path / "p")

        # 2d. Python 3.12 RuntimeError from Path.resolve() on vm_dir / relative file paths
        #     translates cleanly into VmError instead of leaking uncaught RuntimeError.
        (vm_anc / "vm.toml").write_text(
            'name = "ancescape"\nprofile = "vmapple-arm64"\ncpus = 4\ndisk = "disk.img"\n',
            encoding="utf-8",
        )

        def fail_vm_dir_resolve(self: Path, strict: bool = False) -> Path:
            if self == vm_anc:
                raise RuntimeError("Symlink loop")
            return real_resolve(self, strict=strict)

        with (
            patch.object(Path, "resolve", fail_vm_dir_resolve),
            pytest.raises(VmError, match="Cannot resolve VM directory"),
        ):
            optimize_vm(mgr, "ancescape", mounts_path=mounts, proc_root=tmp_path / "p")

        # 3. Oversized hex cpus (5000 hex digits) on live_only=True MUST NOT raise ValueError
        #    and MUST emit an out-of-range note cleanly.
        vm_huge = mgr.vm_dir("hugecpus")
        vm_huge.mkdir(parents=True)
        (vm_huge / "disk.img").write_bytes(b"disk")
        huge_hex = "0x" + ("f" * 5000)
        (vm_huge / "vm.toml").write_text(
            f'name = "hugecpus"\nprofile = "vmapple-arm64"\ncpus = {huge_hex}\n'
            'memory_mib = 8192\ndisk = "disk.img"\n',
            encoding="utf-8",
        )
        with (
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=True),
        ):
            rep_huge = optimize_vm(
                mgr, "hugecpus", live_only=True, mounts_path=mounts, proc_root=tmp_path / "p"
            )
        assert rep_huge.ok is True
        assert any(
            "out-of-range vCPU count" in note and "simbox vm optimize hugecpus --cpus 4" in note
            for note in rep_huge.notes
        )

        # Also check non-positive cpus = 0 emits out-of-range note
        (vm_huge / "vm.toml").write_text(
            'name = "hugecpus"\nprofile = "vmapple-arm64"\ncpus = 0\n'
            'memory_mib = 8192\ndisk = "disk.img"\n',
            encoding="utf-8",
        )
        with (
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=True),
        ):
            rep_zero = optimize_vm(
                mgr, "hugecpus", live_only=True, mounts_path=mounts, proc_root=tmp_path / "p"
            )
        assert rep_zero.ok is True
        assert any("out-of-range vCPU count" in note for note in rep_zero.notes)

    def test_vmapple_in_dir_leaf_symlinks_and_swapped_ancestor_on_symlinked_trimmed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox leaf")
        real_reims = tmp_path / "real reims"
        real_reims.mkdir()
        link_reims = tmp_path / "link reims"
        link_reims.symlink_to(real_reims)
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(link_reims))
        mgr = VmManager(paths)

        mounts = tmp_path / "mounts"
        mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n", encoding="utf-8"
        )

        # 1. Relative in-directory leaf symlinks for disk.img and aux.img MUST NOT be
        #    pre-dereferenced: O_NOFOLLOW/lstat guards must still trigger, defrag must refuse
        #    disk.img, and <aux>.trimmed must be computed as aux.img.trimmed (catching an
        #    escaping symlink there rather than looking at real_aux.img.trimmed).
        vm_rel = mgr.vm_dir("relleaf")
        vm_rel.mkdir(parents=True)
        real_disk = vm_rel / "real_disk.img"
        real_aux = vm_rel / "real_aux.img"
        real_aux_trimmed = vm_rel / "real_aux.img.trimmed"
        outside_secret = tmp_path / "outside-secret.img"
        real_disk.write_bytes(b"real-disk")
        real_aux.write_bytes(b"real-aux")
        real_aux_trimmed.write_bytes(b"real-aux-trimmed")
        outside_secret.write_bytes(b"outside")
        (vm_rel / "disk.img").symlink_to(real_disk)
        (vm_rel / "aux.img").symlink_to(real_aux)
        (vm_rel / "aux.img.trimmed").symlink_to(outside_secret)
        (vm_rel / "vm.toml").write_text(
            'name = "relleaf"\nprofile = "vmapple-arm64"\ncpus = 8\nmemory_mib = 8192\n'
            'disk = "disk.img"\n'
            f'[logs]\nlevel = "{OPTIMAL_REIMS_VGPU_LOG_LEVEL}"\n'
            "[extra_env]\n"
            f'MESA_SHADER_CACHE_MAX_SIZE = "{RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE}"\n'
            '[vmapple]\naux = "aux.img"\n',
            encoding="utf-8",
        )

        rel_tuned: list[Path] = []
        with (
            patch("platform.machine", return_value="x86_64"),
            patch(
                "simbox.optimize.orchestrator.set_btrfs_compression_none",
                side_effect=lambda p: rel_tuned.append(p) or True,
            ),
            patch.object(VmManager, "set_vm_options", return_value="ok") as mock_rel_opts,
        ):
            rep_rel = optimize_vm(
                mgr, "relleaf", cpus=4, mounts_path=mounts, proc_root=tmp_path / "p"
            )
        assert rel_tuned == []
        assert rep_rel.ok is False
        mock_rel_opts.assert_called_once()
        rel_steps = {s.name: s for s in rep_rel.steps}
        assert rel_steps["btrfs_compression"].status == "skipped"
        assert "disk.img" in rel_steps["btrfs_compression"].detail
        assert rel_steps["btrfs_aux_compression"].status == "failed"
        assert "aux.img.trimmed" in rel_steps["btrfs_aux_compression"].detail
        assert "escaping VM directory" in rel_steps["btrfs_aux_compression"].detail
        assert rel_steps["vm_settings"].status == "applied"

        # --defrag on relative in-directory leaf symlink disk.img MUST be refused by os.lstat
        with (
            patch("platform.machine", return_value="x86_64"),
            pytest.raises(VmError, match="Refusing to defragment symlink"),
        ):
            optimize_vm(mgr, "relleaf", defrag=True, mounts_path=mounts, proc_root=tmp_path / "p")

        # When aux.img.trimmed is a regular file while aux.img -> real_aux.img, ONLY
        # aux.img.trimmed is tuned (never real_aux.img or real_aux.img.trimmed).
        (vm_rel / "aux.img.trimmed").unlink()
        (vm_rel / "aux.img.trimmed").write_bytes(b"regular-trimmed")
        rel_reg_tuned: list[Path] = []
        with (
            patch("platform.machine", return_value="x86_64"),
            patch(
                "simbox.optimize.orchestrator.detect_btrfs_nocomp",
                side_effect=lambda p: None if os.path.islink(p) else False,
            ),
            patch(
                "simbox.optimize.orchestrator.set_btrfs_compression_none",
                side_effect=lambda p: rel_reg_tuned.append(p) or True,
            ),
        ):
            rep_rel_reg = optimize_vm(mgr, "relleaf", mounts_path=mounts, proc_root=tmp_path / "p")
        assert rep_rel_reg.ok is True
        assert rel_reg_tuned == [(vm_rel / "aux.img.trimmed").resolve()]

        # 2. Absolute in-directory leaf symlinks for disk and aux MUST also stay un-dereferenced:
        #    disk.img symlink is caught by O_NOFOLLOW and refused by --defrag; aux.img symlink is
        #    skipped and only aux.img.trimmed (not real_aux.img / real_aux.img.trimmed) is tuned.
        vm_abs = mgr.vm_dir("absleaf")
        vm_abs.mkdir(parents=True)
        abs_real_disk = vm_abs / "real_disk.img"
        abs_real_aux = vm_abs / "real_aux.img"
        abs_real_aux_trimmed = vm_abs / "real_aux.img.trimmed"
        abs_disk_link = vm_abs / "disk.img"
        abs_aux_link = vm_abs / "aux.img"
        abs_aux_trimmed = vm_abs / "aux.img.trimmed"
        abs_real_disk.write_bytes(b"real-disk")
        abs_real_aux.write_bytes(b"real-aux")
        abs_real_aux_trimmed.write_bytes(b"real-aux-trimmed")
        abs_disk_link.symlink_to(abs_real_disk)
        abs_aux_link.symlink_to(abs_real_aux)
        abs_aux_trimmed.write_bytes(b"abs-trimmed")
        (vm_abs / "vm.toml").write_text(
            'name = "absleaf"\nprofile = "vmapple-arm64"\ncpus = 4\nmemory_mib = 8192\n'
            f"disk = {_toml_str(abs_disk_link)}\n"
            f'[logs]\nlevel = "{OPTIMAL_REIMS_VGPU_LOG_LEVEL}"\n'
            "[extra_env]\n"
            f'MESA_SHADER_CACHE_MAX_SIZE = "{RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE}"\n'
            f"[vmapple]\naux = {_toml_str(abs_aux_link)}\n",
            encoding="utf-8",
        )

        abs_tuned: list[Path] = []
        with (
            patch("platform.machine", return_value="x86_64"),
            patch(
                "simbox.optimize.orchestrator.detect_btrfs_nocomp",
                side_effect=lambda p: None if os.path.islink(p) else False,
            ),
            patch(
                "simbox.optimize.orchestrator.set_btrfs_compression_none",
                side_effect=lambda p: abs_tuned.append(p) or True,
            ),
        ):
            rep_abs = optimize_vm(mgr, "absleaf", mounts_path=mounts, proc_root=tmp_path / "p")
        assert rep_abs.ok is True
        assert abs_tuned == [abs_aux_trimmed]
        abs_steps = {s.name: s for s in rep_abs.steps}
        assert abs_steps["btrfs_compression"].status == "skipped"
        assert abs_steps["btrfs_aux_compression"].status == "applied"
        assert "aux.img.trimmed" in abs_steps["btrfs_aux_compression"].detail

        # --defrag on absolute in-directory leaf symlink disk.img MUST be refused by os.lstat
        with (
            patch("platform.machine", return_value="x86_64"),
            pytest.raises(VmError, match="Refusing to defragment symlink"),
        ):
            optimize_vm(mgr, "absleaf", defrag=True, mounts_path=mounts, proc_root=tmp_path / "p")

        # 3. Swapped intermediate ancestor on S_ISLNK trimmed_candidate pointing back inside
        #    resolved_vm_dir MUST still be explicitly flagged as an ancestor escape (never
        #    silently skipped just because the symlink target resolves back inside vm_dir).
        vm_swapsym = mgr.vm_dir("ancswapsym")
        vm_swapsym.mkdir(parents=True)
        sub_dir = vm_swapsym / "sub"
        sub_dir.mkdir()
        disk_swapsym = vm_swapsym / "disk.img"
        aux_swapsym = sub_dir / "aux.img"
        disk_swapsym.write_bytes(b"disk")
        aux_swapsym.write_bytes(b"aux")
        outside_swap_dir = tmp_path / "outside_swap_sym_dir"
        outside_swap_dir.mkdir()
        # Symlink inside outside_swap_dir points BACK inside vm_swapsym!
        (outside_swap_dir / "aux.img.trimmed").symlink_to(disk_swapsym.resolve())
        (vm_swapsym / "vm.toml").write_text(
            'name = "ancswapsym"\nprofile = "vmapple-arm64"\ncpus = 8\nmemory_mib = 8192\n'
            'disk = "disk.img"\n'
            f'[logs]\nlevel = "{OPTIMAL_REIMS_VGPU_LOG_LEVEL}"\n'
            "[extra_env]\n"
            f'MESA_SHADER_CACHE_MAX_SIZE = "{RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE}"\n'
            '[vmapple]\naux = "sub/aux.img"\n',
            encoding="utf-8",
        )

        swapsym_targets: list[Path] = []

        def swap_sub_to_outside_with_inward_symlink(p: Path) -> bool:
            swapsym_targets.append(p)
            if p == aux_swapsym.resolve():
                aux_swapsym.unlink()
                sub_dir.rmdir()
                sub_dir.symlink_to(outside_swap_dir)
            return True

        with (
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=False),
            patch(
                "simbox.optimize.orchestrator.set_btrfs_compression_none",
                side_effect=swap_sub_to_outside_with_inward_symlink,
            ),
            patch.object(VmManager, "set_vm_options", return_value="ok") as mock_swapsym_opts,
        ):
            rep_swapsym = optimize_vm(
                mgr, "ancswapsym", cpus=4, mounts_path=mounts, proc_root=tmp_path / "p"
            )
        assert rep_swapsym.ok is False
        mock_swapsym_opts.assert_called_once()
        swapsym_steps = {s.name: s for s in rep_swapsym.steps}
        assert swapsym_steps["btrfs_aux_compression"].status == "failed"
        assert "ancestor escaping VM directory" in swapsym_steps["btrfs_aux_compression"].detail
        assert swapsym_steps["vm_settings"].status == "applied"
        assert "cpus=4" in swapsym_steps["vm_settings"].detail

    def test_vmapple_symlinked_aux_on_btrfs_reports_pending_trimmed_hint_without_tuning_symlink(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox_r6")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims_r6"))
        mgr = VmManager(paths)
        vm_dir = mgr.vm_dir("symauxbtrfs")
        vm_dir.mkdir(parents=True)

        disk = vm_dir / "disk.img"
        real_aux = vm_dir / "real_aux.img"
        aux_link = vm_dir / "aux.img"
        disk.write_bytes(b"disk")
        real_aux.write_bytes(b"real-aux")
        aux_link.symlink_to(real_aux)
        # aux.img.trimmed intentionally absent (pre-first-boot)
        (vm_dir / "vm.toml").write_text(
            'name = "symauxbtrfs"\nprofile = "vmapple-arm64"\ncpus = 4\nmemory_mib = 8192\n'
            'disk = "disk.img"\n'
            f'[logs]\nlevel = "{OPTIMAL_REIMS_VGPU_LOG_LEVEL}"\n'
            "[extra_env]\n"
            f'MESA_SHADER_CACHE_MAX_SIZE = "{RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE}"\n'
            '[vmapple]\naux = "aux.img"\n',
            encoding="utf-8",
        )

        btrfs_mounts = tmp_path / "mounts_r6_btrfs"
        btrfs_mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n",
            encoding="utf-8",
        )
        tuned: list[Path] = []
        with (
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=True),
            patch(
                "simbox.optimize.orchestrator.set_btrfs_compression_none",
                side_effect=lambda p: tuned.append(p) or True,
            ),
        ):
            rep_btrfs = optimize_vm(
                mgr, "symauxbtrfs", mounts_path=btrfs_mounts, proc_root=tmp_path / "p"
            )

        assert rep_btrfs.ok is True
        # Symlinked aux.img (and real_aux.img) MUST NOT be tuned through the symlink
        assert tuned == []
        step_map = {s.name: s for s in rep_btrfs.steps}
        assert "btrfs_aux_compression" in step_map
        assert step_map["btrfs_aux_compression"].status == "skipped"
        assert (
            "aux.img.trimmed not yet created; rerun after first start"
            in step_map["btrfs_aux_compression"].detail
        )
        assert any(
            "aux.img.trimmed does not exist yet" in note
            and "simbox vm optimize symauxbtrfs" in note
            and "after first start" in note
            for note in rep_btrfs.notes
        )

        # On ext4 (non-btrfs), symlinked aux.img with absent aux.img.trimmed emits no btrfs hint
        ext4_mounts = tmp_path / "mounts_r6_ext4"
        ext4_mounts.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} ext4 rw 0 0\n",
            encoding="utf-8",
        )
        with patch("platform.machine", return_value="x86_64"):
            rep_ext4 = optimize_vm(
                mgr, "symauxbtrfs", mounts_path=ext4_mounts, proc_root=tmp_path / "p"
            )
        assert rep_ext4.ok is True
        assert all(s.name != "btrfs_aux_compression" for s in rep_ext4.steps)
        assert not any("aux.img.trimmed" in note for note in rep_ext4.notes)

    def test_wave3_round7_regular_aux_trimmed_uses_parent_fstype(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox_r7")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims_r7"))
        mgr = VmManager(paths)
        vm_dir = mgr.vm_dir("bindaux")
        vm_dir.mkdir(parents=True)

        disk = vm_dir / "disk.img"
        aux_file = vm_dir / "aux.img"
        disk.write_bytes(b"disk")
        aux_file.write_bytes(b"aux")
        # aux.img.trimmed intentionally absent (pre-first-boot)
        (vm_dir / "vm.toml").write_text(
            'name = "bindaux"\nprofile = "vmapple-arm64"\ncpus = 4\nmemory_mib = 8192\n'
            'disk = "disk.img"\n'
            f'[logs]\nlevel = "{OPTIMAL_REIMS_VGPU_LOG_LEVEL}"\n'
            "[extra_env]\n"
            f'MESA_SHADER_CACHE_MAX_SIZE = "{RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE}"\n'
            '[vmapple]\naux = "aux.img"\n',
            encoding="utf-8",
        )

        # Case 1: Regular aux.img bind-mounted on btrfs inside an ext4 parent directory ->
        # aux.img IS tuned, and NO pending aux.img.trimmed rerun hint is emitted.
        mounts_aux_btrfs_parent_ext4 = tmp_path / "mounts_aux_btrfs_parent_ext4"
        mounts_aux_btrfs_parent_ext4.write_text(
            f"/dev/nvme0n1p1 {_mount_escape(tmp_path)} ext4 rw 0 0\n"
            f"/dev/nvme0n1p2 {_mount_escape(aux_file.resolve())} btrfs rw 0 0\n",
            encoding="utf-8",
        )
        tuned_case1: list[Path] = []
        with (
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=False),
            patch(
                "simbox.optimize.orchestrator.set_btrfs_compression_none",
                side_effect=lambda p: tuned_case1.append(p) or True,
            ),
        ):
            rep1 = optimize_vm(
                mgr,
                "bindaux",
                mounts_path=mounts_aux_btrfs_parent_ext4,
                proc_root=tmp_path / "p",
            )

        assert rep1.ok is True
        assert tuned_case1 == [aux_file]
        steps1 = {s.name: s for s in rep1.steps}
        assert steps1["btrfs_aux_compression"].status == "applied"
        assert "aux.img.trimmed" not in steps1["btrfs_aux_compression"].detail
        assert not any("aux.img.trimmed" in note for note in rep1.notes)

        # Case 2: Regular aux.img bind-mounted on ext4 inside a btrfs parent directory ->
        # aux.img is NOT tuned, and pending aux.img.trimmed rerun hint IS emitted!
        mounts_aux_ext4_parent_btrfs = tmp_path / "mounts_aux_ext4_parent_btrfs"
        mounts_aux_ext4_parent_btrfs.write_text(
            f"/dev/nvme0n1p2 {_mount_escape(tmp_path)} btrfs rw 0 0\n"
            f"/dev/nvme0n1p1 {_mount_escape(aux_file.resolve())} ext4 rw 0 0\n",
            encoding="utf-8",
        )
        tuned_case2: list[Path] = []
        with (
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.optimize.orchestrator.detect_btrfs_nocomp", return_value=True),
            patch(
                "simbox.optimize.orchestrator.set_btrfs_compression_none",
                side_effect=lambda p: tuned_case2.append(p) or True,
            ),
        ):
            rep2 = optimize_vm(
                mgr,
                "bindaux",
                mounts_path=mounts_aux_ext4_parent_btrfs,
                proc_root=tmp_path / "p",
            )

        assert rep2.ok is True
        assert tuned_case2 == []
        steps2 = {s.name: s for s in rep2.steps}
        assert "btrfs_aux_compression" in steps2
        assert steps2["btrfs_aux_compression"].status == "skipped"
        assert (
            "aux.img.trimmed not yet created; rerun after first start"
            in steps2["btrfs_aux_compression"].detail
        )
        assert any(
            "aux.img.trimmed does not exist yet" in note
            and "simbox vm optimize bindaux" in note
            and "after first start" in note
            for note in rep2.notes
        )


def _make_elf_header(
    *,
    ei_class: int = 2,  # ELFCLASS64
    ei_data: int = 1,  # ELFDATA2LSB
    e_type: int = 3,  # ET_DYN
    e_machine: int = 62,  # EM_X86_64
) -> bytes:
    return struct.pack(
        "<4sBBBB8sHH",
        b"\x7fELF",
        ei_class,
        ei_data,
        1,  # EV_CURRENT
        0,  # ELFOSABI_NONE
        b"\x00" * 8,
        e_type,
        e_machine,
    )


class TestWave4JemallocAndExtraEnvAndLegacyHda:
    def test_detect_host_jemalloc_abi_permissions_roots_and_fallback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.optimize import detect_host_jemalloc
        from simbox.optimize.jemalloc import _get_jemalloc_fallback_candidates

        trusted_lib = tmp_path / "usr" / "lib"
        untrusted_lib = tmp_path / "tmp_evil"
        trusted_lib.mkdir(parents=True)
        untrusted_lib.mkdir(parents=True)

        valid_x64_elf = _make_elf_header(ei_class=2, ei_data=1, e_type=3, e_machine=62)
        valid_arm64_elf = _make_elf_header(ei_class=2, ei_data=1, e_type=3, e_machine=183)
        elf32_hdr = _make_elf_header(ei_class=1, ei_data=1, e_type=3, e_machine=3)
        exec_hdr = _make_elf_header(ei_class=2, ei_data=1, e_type=2, e_machine=62)

        good_so = trusted_lib / "libjemalloc.so.2.5.3"
        good_so.write_bytes(valid_x64_elf)
        good_so.chmod(0o644)
        good_link = trusted_lib / "libjemalloc.so.2"
        good_link.symlink_to(good_so.name)

        world_writable = trusted_lib / "libjemalloc-ww.so.2"
        world_writable.write_bytes(valid_x64_elf)
        world_writable.chmod(0o666)

        evil_so = untrusted_lib / "libjemalloc.so.2"
        evil_so.write_bytes(valid_x64_elf)
        evil_so.chmod(0o644)
        escape_link = trusted_lib / "libjemalloc-escape.so.2"
        escape_link.symlink_to(evil_so)

        bad_elf32 = trusted_lib / "libjemalloc-32.so.2"
        bad_elf32.write_bytes(elf32_hdr)
        bad_elf32.chmod(0o644)

        bad_arm64 = trusted_lib / "libjemalloc-arm64.so.2"
        bad_arm64.write_bytes(valid_arm64_elf)
        bad_arm64.chmod(0o644)

        bad_exec = trusted_lib / "libjemalloc-exec.so.2"
        bad_exec.write_bytes(exec_hdr)
        bad_exec.chmod(0o644)

        bad_unreadable = trusted_lib / "libjemalloc-unreadable.so.2"
        bad_unreadable.write_bytes(valid_x64_elf)
        bad_unreadable.chmod(0o000)

        try:
            monkeypatch.setattr(
                "simbox.optimize.jemalloc._TRUSTED_SYSTEM_LIB_ROOTS", (trusted_lib,)
            )
            monkeypatch.setattr("simbox.optimize.jemalloc._JEMALLOC_FALLBACK_CANDIDATES", ())

            # 0. Non-Linux hosts immediately return None without probing ldconfig.
            with (
                patch("sys.platform", "darwin"),
                patch("subprocess.run") as mock_darwin_run,
            ):
                assert detect_host_jemalloc() is None
            mock_darwin_run.assert_not_called()

            # 0b. Arch-aware fallback list orders /usr/lib64 ahead of /usr/lib and never
            #     cross-probes foreign multiarch dirs.
            monkeypatch.setattr("simbox.optimize.jemalloc._JEMALLOC_FALLBACK_CANDIDATES", None)
            with patch("platform.machine", return_value="x86_64"):
                x64_cands = _get_jemalloc_fallback_candidates()
            assert x64_cands == (
                Path("/usr/lib64/libjemalloc.so.2"),
                Path("/usr/lib/x86_64-linux-gnu/libjemalloc.so.2"),
                Path("/usr/lib/libjemalloc.so.2"),
            )
            assert all("aarch64-linux-gnu" not in str(p) for p in x64_cands)

            with patch("platform.machine", return_value="aarch64"):
                arm_cands = _get_jemalloc_fallback_candidates()
            assert arm_cands == (
                Path("/usr/lib64/libjemalloc.so.2"),
                Path("/usr/lib/aarch64-linux-gnu/libjemalloc.so.2"),
                Path("/usr/lib/libjemalloc.so.2"),
            )
            assert all("x86_64-linux-gnu" not in str(p) for p in arm_cands)

            monkeypatch.setattr("simbox.optimize.jemalloc._JEMALLOC_FALLBACK_CANDIDATES", ())

            # 1. ldconfig -p filters native x86-64 ABI, skips 32-bit, wrong-arch, non-ET_DYN,
            #    unreadable, untrusted, world-writable, and symlink escape, returning verified
            #    regular native 64-bit ET_DYN ELF.
            # Root can read a 0o000 file, so only list the unreadable candidate for
            # unprivileged runs (mirrors the euid guard in the fallback checks below).
            unreadable_line = (
                f"\tlibjemalloc.so.2 (libc6,x86-64) => {bad_unreadable}\n"
                if os.geteuid() != 0
                else ""
            )
            ldconfig_out = (
                f"\tlibjemalloc.so.2 (libc6) => {good_link}\n"
                f"\tlibjemalloc.so.2 (libc6,x86-64) => {bad_elf32}\n"
                f"\tlibjemalloc.so.2 (libc6,x86-64) => {bad_arm64}\n"
                f"\tlibjemalloc.so.2 (libc6,x86-64) => {bad_exec}\n"
                f"{unreadable_line}"
                f"\tlibjemalloc.so.2 (libc6,x86-64) => {world_writable}\n"
                f"\tlibjemalloc.so.2 (libc6,x86-64) => {escape_link}\n"
                f"\tlibjemalloc.so.2 (libc6,x86-64) => {evil_so}\n"
                f"\tlibjemalloc.so.2 (libc6,x86-64) => {good_link}\n"
            )
            fake_proc = subprocess.CompletedProcess(
                ["/usr/bin/ldconfig", "-p"], 0, stdout=ldconfig_out, stderr=""
            )
            with (
                patch("sys.platform", "linux"),
                patch("platform.machine", return_value="x86_64"),
                patch("shutil.which", return_value="/usr/bin/ldconfig"),
                patch("subprocess.run", return_value=fake_proc) as mock_run,
            ):
                found = detect_host_jemalloc()
            assert found == good_so.resolve()
            assert mock_run.call_args.kwargs["env"]["LC_ALL"] == "C"

            # 2. When only 32-bit entry exists on x86_64, ldconfig returns None and fallback is
            #    probed.
            only_32 = subprocess.CompletedProcess(
                ["/usr/bin/ldconfig", "-p"],
                0,
                stdout=f"\tlibjemalloc.so.2 (libc6) => {good_link}\n",
                stderr="",
            )
            monkeypatch.setattr(
                "simbox.optimize.jemalloc._JEMALLOC_FALLBACK_CANDIDATES", (good_link,)
            )
            with (
                patch("sys.platform", "linux"),
                patch("platform.machine", return_value="x86_64"),
                patch("shutil.which", return_value="/usr/bin/ldconfig"),
                patch("subprocess.run", return_value=only_32),
            ):
                assert detect_host_jemalloc() == good_so.resolve()

            # 3. Negative fallback tests: 32-bit ELF, wrong arch, ET_EXEC, unreadable,
            #    world-writable, directory, and symlink escape are ALL rejected.
            dir_cand = trusted_lib / "dir_libjemalloc.so.2"
            dir_cand.mkdir()
            neg_candidates = [
                bad_elf32,
                bad_arm64,
                bad_exec,
                world_writable,
                dir_cand,
                escape_link,
            ]
            if os.geteuid() != 0:
                neg_candidates.append(bad_unreadable)
            monkeypatch.setattr(
                "simbox.optimize.jemalloc._JEMALLOC_FALLBACK_CANDIDATES",
                tuple(neg_candidates),
            )
            with (
                patch("sys.platform", "linux"),
                patch("platform.machine", return_value="x86_64"),
                patch("shutil.which", return_value=None),
            ):
                assert detect_host_jemalloc() is None
        finally:
            bad_unreadable.chmod(0o644)

    def test_update_vm_toml_extra_env_preserves_comments_keys_and_validates(
        self, tmp_path: Path
    ) -> None:
        from enum import Enum

        from simbox.optimize import update_vm_toml_extra_env

        vm_dir = tmp_path / "vm_env"
        vm_dir.mkdir()
        toml_file = vm_dir / "vm.toml"
        toml_file.write_text(
            '# Top comment\nname = "macos26"\nprofile = "q35-x86_64"\n\n'
            '[q35]\ncpu_flags = "+avx,check"\n',
            encoding="utf-8",
        )
        toml_file.chmod(0o640)

        # Appends [extra_env] cleanly when absent.
        applied = update_vm_toml_extra_env(
            vm_dir,
            {"REIMS_NO_LEGACY_HDA": "1", "LD_PRELOAD": "/usr/lib/libjemalloc.so.2"},
        )
        assert applied == {
            "REIMS_NO_LEGACY_HDA": "1",
            "LD_PRELOAD": "/usr/lib/libjemalloc.so.2",
        }
        raw = toml_file.read_text(encoding="utf-8")
        assert "# Top comment" in raw
        assert (toml_file.stat().st_mode & 0o777) == 0o640
        doc = tomllib.loads(raw)
        assert doc["extra_env"] == {
            "REIMS_NO_LEGACY_HDA": "1",
            "LD_PRELOAD": "/usr/lib/libjemalloc.so.2",
        }

        # Idempotent when values already match.
        assert update_vm_toml_extra_env(vm_dir, {"REIMS_NO_LEGACY_HDA": "1"}) == {}

        # Preserves existing keys in preserve_existing_keys while updating others in-place.
        applied2 = update_vm_toml_extra_env(
            vm_dir,
            {"LD_PRELOAD": "/usr/lib/other.so", "REIMS_NO_LEGACY_HDA": "0", "NEW_KEY": "val"},
            preserve_existing_keys=("LD_PRELOAD",),
        )
        assert applied2 == {"REIMS_NO_LEGACY_HDA": "0", "NEW_KEY": "val"}
        doc2 = tomllib.loads(toml_file.read_text(encoding="utf-8"))
        assert doc2["extra_env"]["LD_PRELOAD"] == "/usr/lib/libjemalloc.so.2"
        assert doc2["extra_env"]["REIMS_NO_LEGACY_HDA"] == "0"
        assert doc2["extra_env"]["NEW_KEY"] == "val"

        REIMS = Enum("REIMS", {"NO_LEGACY_HDA": "REIMS_NO_LEGACY_HDA"}, type=str)
        update_vm_toml_extra_env(vm_dir, {REIMS.NO_LEGACY_HDA: "1"})
        saved = tomllib.loads(toml_file.read_text(encoding="utf-8"))
        assert saved["extra_env"]["REIMS_NO_LEGACY_HDA"] == "1"

        # Non-BMP Unicode values (e.g., emoji paths) serialize as valid TOML 1.0 UTF-8
        # both on insert and in-place replacement.
        emoji_val = "/tmp/🚀/libjemalloc.so.2"
        applied_uni = update_vm_toml_extra_env(vm_dir, {"EMOJI_PATH": emoji_val})
        assert applied_uni == {"EMOJI_PATH": emoji_val}
        doc_uni = tomllib.loads(toml_file.read_text(encoding="utf-8"))
        assert doc_uni["extra_env"]["EMOJI_PATH"] == emoji_val
        emoji_val2 = "/tmp/🧪/updated.so"
        assert update_vm_toml_extra_env(vm_dir, {"EMOJI_PATH": emoji_val2}) == {
            "EMOJI_PATH": emoji_val2
        }
        assert (
            tomllib.loads(toml_file.read_text(encoding="utf-8"))["extra_env"]["EMOJI_PATH"]
            == emoji_val2
        )

        # Validation rejects bad keys, control chars, lone surrogates, and inline table conflicts.
        with pytest.raises(VmError, match="Invalid \\[extra_env\\] variable name"):
            update_vm_toml_extra_env(vm_dir, {"1BAD": "x"})
        with pytest.raises(VmError, match="control characters"):
            update_vm_toml_extra_env(vm_dir, {"GOOD_KEY": "bad\nval"})
        with pytest.raises(VmError, match="control characters"):
            update_vm_toml_extra_env(vm_dir, {"GOOD_KEY": "bad\x00val"})
        with pytest.raises(VmError, match="lone surrogates"):
            update_vm_toml_extra_env(vm_dir, {"GOOD_KEY": "bad\ud800val"})

        # Lock contention: active vm_lifecycle_lock blocks update_vm_toml_extra_env immediately.
        with (
            vm_lifecycle_lock(vm_dir, action="start VM 'vm_env'"),
            pytest.raises(VmError, match="another VM lifecycle operation"),
        ):
            update_vm_toml_extra_env(vm_dir, {"LOCKED_KEY": "1"})

        inline_dir = tmp_path / "vm_inline"
        inline_dir.mkdir()
        (inline_dir / "vm.toml").write_text(
            'name = "x"\nprofile = "q35-x86_64"\nextra_env = { FOO = "bar" }\n',
            encoding="utf-8",
        )
        with pytest.raises(VmError, match="Cannot append \\[extra_env\\]"):
            update_vm_toml_extra_env(inline_dir, {"REIMS_NO_LEGACY_HDA": "1"})

    def test_optimize_vm_jemalloc_and_legacy_hda_lifecycle(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox_w4_opt")
        mgr = VmManager(paths)
        vm_dir = tmp_path / "vms" / "macos26"
        vm_dir.mkdir(parents=True)
        (vm_dir / "disk.img").write_bytes(b"\x00" * 4096)
        opt_lvl = "warn,reims_vgpu_vulkan::rt_platform=info,reims_vgpu_vulkan::device_choice=info"
        (vm_dir / "vm.toml").write_text(
            'name = "macos26"\nprofile = "q35-x86_64"\ncpus = 4\ndisk = "disk.img"\n'
            f'[logs]\nlevel = "{opt_lvl}"\n'
            '[q35]\ncpu_flags = "+avx,+clflushopt,+fsrm,+rdpid,+xsavec,+xgetbv1,check"\n'
            '[extra_env]\nMESA_SHADER_CACHE_MAX_SIZE = "4G"\n',
            encoding="utf-8",
        )
        fake_jemalloc = tmp_path / "usr" / "lib" / "libjemalloc.so.2"
        fake_jemalloc.parent.mkdir(parents=True)
        fake_jemalloc.write_bytes(_make_elf_header())
        fake_jemalloc.chmod(0o644)

        mounts = tmp_path / "mounts"
        mounts.write_text("/dev/sda1 / ext4 rw 0 0\n", encoding="utf-8")

        with (
            patch.object(mgr, "vm_dir", return_value=vm_dir),
            patch("simbox.optimize.orchestrator.detect_host_jemalloc", return_value=fake_jemalloc),
        ):
            rep1 = optimize_vm(
                mgr,
                "macos26",
                mounts_path=mounts,
                cpuinfo_path=tmp_path / "missing_cpuinfo",
                proc_root=tmp_path / "p",
            )
            steps1 = {s.name: s for s in rep1.steps}
            assert steps1["jemalloc"].status == "applied"
            assert steps1["legacy_hda"].status == "applied"
            doc1 = tomllib.loads((vm_dir / "vm.toml").read_text(encoding="utf-8"))
            assert doc1["extra_env"]["LD_PRELOAD"] == str(fake_jemalloc)
            assert doc1["extra_env"]["REIMS_NO_LEGACY_HDA"] == "1"

            # Second run is already_optimal for both!
            rep2 = optimize_vm(
                mgr,
                "macos26",
                mounts_path=mounts,
                cpuinfo_path=tmp_path / "missing_cpuinfo",
                proc_root=tmp_path / "p",
            )
            steps2 = {s.name: s for s in rep2.steps}
            assert steps2["jemalloc"].status == "already_optimal"
            assert steps2["legacy_hda"].status == "already_optimal"

            # Existing custom non-jemalloc LD_PRELOAD is preserved with skipped step!
            (vm_dir / "vm.toml").write_text(
                'name = "macos26"\nprofile = "q35-x86_64"\ncpus = 4\ndisk = "disk.img"\n'
                f'[logs]\nlevel = "{opt_lvl}"\n'
                '[q35]\ncpu_flags = "+avx,check"\n'
                '[extra_env]\nMESA_SHADER_CACHE_MAX_SIZE = "4G"\n'
                'LD_PRELOAD = "/usr/lib/libcustom.so"\n',
                encoding="utf-8",
            )
            rep3 = optimize_vm(
                mgr,
                "macos26",
                cpuid=False,
                disable_legacy_hda=False,
                mounts_path=mounts,
                proc_root=tmp_path / "p",
            )
            steps3 = {s.name: s for s in rep3.steps}
            assert steps3["jemalloc"].status == "skipped"
            assert "Preserved existing non-jemalloc" in steps3["jemalloc"].detail
            assert steps3["legacy_hda"].status == "skipped"
            assert "--keep-legacy-hda" in steps3["legacy_hda"].detail
            doc3 = tomllib.loads((vm_dir / "vm.toml").read_text(encoding="utf-8"))
            assert doc3["extra_env"]["LD_PRELOAD"] == "/usr/lib/libcustom.so"
            assert "REIMS_NO_LEGACY_HDA" not in doc3["extra_env"]

            # --no-jemalloc skips jemalloc.
            rep4 = optimize_vm(
                mgr,
                "macos26",
                cpuid=False,
                enable_jemalloc=False,
                mounts_path=mounts,
                proc_root=tmp_path / "p",
            )
            steps4 = {s.name: s for s in rep4.steps}
            assert steps4["jemalloc"].status == "skipped"
            assert "--no-jemalloc" in steps4["jemalloc"].detail

            # Active vm_lifecycle_lock blocks optimize_vm [extra_env] updates.
            with (
                vm_lifecycle_lock(vm_dir, action="start VM 'macos26'"),
                pytest.raises(VmError, match="another VM lifecycle operation"),
            ):
                optimize_vm(
                    mgr,
                    "macos26",
                    cpuid=False,
                    mounts_path=mounts,
                    proc_root=tmp_path / "p",
                )

        # vmapple-arm64 skips legacy_hda cleanly.
        arm_dir = tmp_path / "vms" / "macos27"
        arm_dir.mkdir(parents=True)
        (arm_dir / "disk.img").write_bytes(b"\x00" * 4096)
        (arm_dir / "vm.toml").write_text(
            'name = "macos27"\nprofile = "vmapple-arm64"\ncpus = 4\ndisk = "disk.img"\n'
            f'[logs]\nlevel = "{opt_lvl}"\n'
            '[extra_env]\nMESA_SHADER_CACHE_MAX_SIZE = "4G"\n',
            encoding="utf-8",
        )
        with patch.object(mgr, "vm_dir", return_value=arm_dir):
            rep_arm = optimize_vm(mgr, "macos27", mounts_path=mounts, proc_root=tmp_path / "p")
        steps_arm = {s.name: s for s in rep_arm.steps}
        assert steps_arm["legacy_hda"].status == "skipped"
        assert "only applies to q35-x86_64" in steps_arm["legacy_hda"].detail

    def test_wave5_guest_summary_and_running_arm64_skip_messages(self, tmp_path: Path) -> None:
        from simbox.optimize.guest import (
            parse_guest_optimize_summary,
        )

        full_out = (
            "Applied noise before summary\n"
            "=== simbox macOS debloat summary ===\n"
            "Applied (8):\n"
            "  + spotlight:off\n"
            "  + siri:off\n"
            "  + timemachine:off\n"
            "  + ui:dock-no-delay\n"
            "  + screensaver:off\n"
            "  + power:sleep-off\n"
            "  + macos:disable:com.apple.audiomxd\n"
            "  + sshd:multiplexing\n"
            "Skipped/Warnings (1):\n"
            "  - sim:cache-prune (xcrun timed out)\n"
        )
        summary = parse_guest_optimize_summary(full_out)[1]
        assert summary.startswith("Applied 8 optimization(s): spotlight:off, siri:off")
        assert "(+2 more)" in summary
        assert "(1 skipped/warning(s))" in summary
        assert not summary.endswith(":")

        zero_with_skips = (
            "=== simbox macOS debloat summary ===\n"
            "Applied (0):\n"
            "Skipped/Warnings (2):\n"
            "  - sudo unavailable\n"
            "  - defaults unavailable\n"
        )
        zero_status, zero_detail = parse_guest_optimize_summary(zero_with_skips)
        assert zero_status == "skipped"
        assert zero_detail == "Applied 0 optimizations (2 skipped/warning(s))"
        assert "already tuned" not in zero_detail

        zero_clean_status, zero_clean_detail = parse_guest_optimize_summary(
            "=== simbox macOS debloat summary ===\nApplied (0):\nSkipped/Warnings (0):\n"
        )
        assert zero_clean_status == "applied"
        assert zero_clean_detail == "Applied 0 optimizations"

        # Running vmapple-arm64 VM reports x86_64-only steps as profile-inapplicable,
        # and does not instruct stopping the VM for legacy HDA / CPUID tuning.
        paths = SimboxPaths(home=tmp_path / "home")
        mgr = VmManager(paths)
        arm_dir = tmp_path / "vms" / "macos27"
        arm_dir.mkdir(parents=True)
        (arm_dir / "disk.img").write_bytes(b"\x00" * 4096)
        (arm_dir / "vm.toml").write_text(
            'name = "macos27"\nprofile = "vmapple-arm64"\ncpus = 4\ndisk = "disk.img"\n',
            encoding="utf-8",
        )
        mounts = tmp_path / "mounts"
        mounts.write_text(f"/dev/sda1 {tmp_path} ext4 rw 0 0\n", encoding="utf-8")
        with (
            patch.object(mgr, "vm_dir", return_value=arm_dir),
            patch("simbox.optimize.orchestrator.resolve_live_vm_pid", return_value=12345),
        ):
            rep_running_arm = optimize_vm(
                mgr, "macos27", pin=False, mounts_path=mounts, proc_root=tmp_path / "p"
            )
        steps = {s.name: s for s in rep_running_arm.steps}
        assert "do not apply to profile" in steps["cpuid_flags"].detail
        assert "only applies to q35-x86_64" in steps["legacy_hda"].detail
        joined_notes = "\n".join(rep_running_arm.notes)
        assert "legacy HDA" not in joined_notes
        assert "CPUID" not in joined_notes
        assert "jemalloc" in joined_notes


class TestMultiVendorGpuShaderCacheOptimize:
    def test_detect_host_gpu_vendors_and_nvidia_shader_cache(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.optimize import (
            RECOMMENDED_NVIDIA_SHADER_CACHE_SIZE,
            detect_host_gpu_vendors,
            optimize_vm,
        )

        pci_root = tmp_path / "pci"
        nv = pci_root / "0000:01:00.0"
        amd = pci_root / "0000:02:00.0"
        net = pci_root / "0000:03:00.0"
        for d in (nv, amd, net):
            d.mkdir(parents=True)
        (nv / "class").write_text("0x030000\n", encoding="utf-8")
        (nv / "vendor").write_text("0x10de\n", encoding="utf-8")
        (amd / "class").write_text("0x030200\n", encoding="utf-8")
        (amd / "vendor").write_text("0x1002\n", encoding="utf-8")
        (net / "class").write_text("0x020000\n", encoding="utf-8")
        (net / "vendor").write_text("0x8086\n", encoding="utf-8")

        assert detect_host_gpu_vendors(pci_root=pci_root) == ("nvidia", "amd")

        monkeypatch.setattr("simbox.optimize.jemalloc._SYS_PCI_DEVICES_ROOT", pci_root)
        vm_dir = tmp_path / "vm"
        vm_dir.mkdir()
        (vm_dir / "vm.toml").write_text(
            'name = "mac26"\nprofile = "q35-x86_64"\ncpus = 4\ndisk = "disk.qcow2"\n'
            '[q35]\ncpu_flags = "+ssse3,check"\n',
            encoding="utf-8",
        )
        (vm_dir / "disk.qcow2").write_bytes(b"qcow2")

        recorded: dict[str, object] = {}

        class FakeMgr:
            def vm_dir(self, _name: str) -> Path:
                return vm_dir

            def set_vm_options(self, _name: str, **kwargs: object) -> str:
                recorded.update(kwargs)
                return ""

        optimize_vm(
            FakeMgr(),  # type: ignore[arg-type]
            "mac26",
            pin=False,
            cpuid=False,
            enable_jemalloc=False,
            disable_legacy_hda=False,
        )
        env_vars = recorded.get("env_vars")
        assert isinstance(env_vars, dict)
        assert env_vars["MESA_SHADER_CACHE_MAX_SIZE"] == RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE
        assert env_vars["__GL_SHADER_DISK_CACHE"] == "1"
        assert env_vars["__GL_SHADER_DISK_CACHE_SIZE"] == RECOMMENDED_NVIDIA_SHADER_CACHE_SIZE

        # When MESA_SHADER_CACHE_MAX_SIZE is already 4G, report only the NVIDIA keys applied
        mesa_sz = RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE
        (vm_dir / "vm.toml").write_text(
            'name = "mac26"\nprofile = "q35-x86_64"\ncpus = 4\ndisk = "disk.qcow2"\n'
            '[q35]\ncpu_flags = "+ssse3,check"\n'
            f'[extra_env]\nMESA_SHADER_CACHE_MAX_SIZE = "{mesa_sz}"\n',
            encoding="utf-8",
        )
        recorded.clear()
        rep_nv_only = optimize_vm(
            FakeMgr(),  # type: ignore[arg-type]
            "mac26",
            pin=False,
            cpuid=False,
            tune_log_level=False,
            enable_jemalloc=False,
            disable_legacy_hda=False,
        )
        vm_step = next(s for s in rep_nv_only.steps if s.name == "vm_settings")
        assert "MESA_SHADER_CACHE_MAX_SIZE" not in vm_step.detail
        assert "__GL_SHADER_DISK_CACHE=1" in vm_step.detail
        assert (
            f"__GL_SHADER_DISK_CACHE_SIZE={RECOMMENDED_NVIDIA_SHADER_CACHE_SIZE}" in vm_step.detail
        )
