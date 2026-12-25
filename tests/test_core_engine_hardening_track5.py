"""Regression tests for v0.2.0 Track 5 (Domain 1: Core, Engine, Guest, Doctor)."""

from __future__ import annotations

import fcntl
import gzip
import io
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path
from unittest.mock import patch

import pytest

from simbox import doctor, drivers, profiles
from simbox import paths as paths_mod
from simbox.core import archive, fs, host, net, subproc, validate
from simbox.engine import patches, prebuilt, source_build
from simbox.engine.lock import engine_install_locks
from simbox.engine.models import ReleaseAsset, ReleaseInfo
from simbox.errors import DriverError, EngineInstallError, ProfileError, SubprocessError
from simbox.paths import SimboxPaths


def test_safe_extract_tar_gz_wraps_truncated_gzip_eof(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb") as gz, tarfile.open(fileobj=gz, mode="w") as tf:
        info = tarfile.TarInfo("hello.txt")
        payload = os.urandom(65536)
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    truncated = tmp_path / "truncated.tar.gz"
    truncated.write_bytes(buf.getvalue()[: len(buf.getvalue()) // 2])

    with pytest.raises(EngineInstallError, match="Failed to extract archive"):
        archive.safe_extract_tar_gz(truncated, tmp_path / "out")


def test_atomic_write_suppresses_cleanup_oserror_without_masking_primary(tmp_path: Path) -> None:
    target = tmp_path / "file.txt"

    with (
        patch("os.replace", side_effect=OSError("disk full")),
        patch.object(Path, "unlink", side_effect=OSError("unlink failed")),
        pytest.raises(OSError, match="disk full"),
    ):
        fs.atomic_write_text(target, "abc")

    with (
        patch("os.replace", side_effect=OSError("disk full bytes")),
        patch.object(Path, "unlink", side_effect=OSError("unlink failed")),
        pytest.raises(OSError, match="disk full bytes"),
    ):
        fs.atomic_write_bytes(target, b"abc")


def test_parse_mounts_table_and_is_hardware_vulkan_gpu() -> None:
    table = host.parse_mounts_table(
        "/dev/sda1 / ext4 rw 0 0\n/dev/nvme0n1p2 /var/lib/simbox btrfs rw 0 0\n"
    )
    assert host.lookup_mount_fstype(table, Path("/var/lib/simbox/vms/a.img")) == "btrfs"
    assert host.lookup_mount_fstype(table, Path("/tmp/a.img")) == "ext4"

    assert host.is_hardware_vulkan_gpu(
        {
            "device_name": "AMD Radeon RX 7900 XTX",
            "device_type": "PHYSICAL_DEVICE_TYPE_DISCRETE_GPU",
        }
    )
    assert not host.is_hardware_vulkan_gpu(
        {"device_name": "llvmpipe", "device_type": "PHYSICAL_DEVICE_TYPE_CPU"}
    )
    assert not host.is_hardware_vulkan_gpu(
        {"device_name": "", "device_type": "PHYSICAL_DEVICE_TYPE_DISCRETE_GPU"}
    )
    assert not host.is_hardware_vulkan_gpu(
        {"device_name": "MysteryGPU", "device_type": "PHYSICAL_DEVICE_TYPE_OTHER"}
    )


def test_fetch_github_releases_rejects_non_dict_entries() -> None:
    class _FakeResp:
        def __init__(self) -> None:
            self.headers: dict[str, str] = {}

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    class _FakeOpener:
        def open(self, req: object, timeout: float = 0.0) -> _FakeResp:
            return _FakeResp()

    with (
        patch(
            "simbox.core.net.build_url_opener",
            return_value=_FakeOpener(),
        ),
        patch(
            "simbox.core.net.read_bounded_stream",
            return_value=b'[{"tag_name": "v1"}, "not-a-dict"]',
        ),
        pytest.raises(EngineInstallError, match="expected list of JSON objects"),
    ):
        net.fetch_github_releases("https://api.github.com/repos/owner/repo/releases")


def test_run_bounded_terminates_process_group_on_timeout() -> None:
    with pytest.raises(subprocess.TimeoutExpired):
        subproc.run_bounded(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            timeout=0.15,
            env=None,
            cwd=None,
            max_bytes=4096,
        )


def test_strict_json_loads_wraps_recursion_error() -> None:
    with (
        patch.object(json, "loads", side_effect=RecursionError("maximum recursion depth")),
        pytest.raises(ValueError, match="JSON nesting too deep"),
    ):
        validate.strict_json_loads("[]")


def test_doctor_vulkan_prefers_discrete_and_fails_on_nonzero_exit() -> None:
    nonzero_proc = subprocess.CompletedProcess(
        ["vulkaninfo", "--summary"],
        1,
        stdout="deviceType = PHYSICAL_DEVICE_TYPE_DISCRETE_GPU\ndeviceName = Fake\n",
        stderr="driver crash",
    )
    with (
        patch("shutil.which", return_value="/usr/bin/vulkaninfo"),
        patch("subprocess.run", return_value=nonzero_proc),
    ):
        res, gpus = doctor._check_vulkan()
    assert res.severity is doctor.Severity.FAIL
    assert gpus == ()

    multi_out = (
        "Devices:\n"
        "========\n"
        "GPU0:\n"
        "\tdeviceType = PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU\n"
        "\tdeviceName = Intel Iris\n"
        "GPU1:\n"
        "\tdeviceType = PHYSICAL_DEVICE_TYPE_DISCRETE_GPU\n"
        "\tdeviceName = NVIDIA RTX 5090\n"
    )
    ok_proc = subprocess.CompletedProcess(
        ["vulkaninfo", "--summary"], 0, stdout=multi_out, stderr=""
    )
    with (
        patch("shutil.which", return_value="/usr/bin/vulkaninfo"),
        patch("subprocess.run", return_value=ok_proc),
    ):
        res_ok, gpus_ok = doctor._check_vulkan()
    assert res_ok.severity is doctor.Severity.OK
    assert "NVIDIA RTX 5090" in res_ok.summary
    assert len(gpus_ok) == 2


def test_doctor_downgrades_kvm_fail_to_warn_for_tcg_profile(tmp_path: Path) -> None:
    tcg_profile = profiles.get_profile("macos27-arm64")
    assert tcg_profile.accelerator is profiles.Accelerator.TCG
    paths = SimboxPaths(home=tmp_path / "simbox")
    fake_kvm_fail = doctor.CheckResult(
        name="kvm",
        severity=doctor.Severity.FAIL,
        summary="/dev/kvm not found",
        detail="Missing /dev/kvm.",
    )
    fake_ok = doctor.CheckResult(name="ok", severity=doctor.Severity.OK, summary="ok")
    meminfo = tmp_path / "meminfo"
    meminfo.write_text("MemTotal: 16777216 kB\nSwapTotal: 1048576 kB\n")
    with (
        patch.object(doctor, "_PROC_MEMINFO", meminfo),
        patch("platform.release", return_value="6.12.0"),
        patch("platform.machine", return_value="x86_64"),
        patch("os.cpu_count", return_value=8),
        patch.object(doctor, "_check_disk", return_value=(fake_ok, 100.0, "ext4")),
        patch.object(doctor, "_check_host_libs", return_value=fake_ok),
        patch.object(doctor, "get_engine_status", return_value=None),
        patch.object(doctor, "_check_engine", return_value=fake_ok),
        patch.object(doctor, "_check_mglru", return_value=fake_ok),
        patch.object(doctor, "_check_kvm_tuning", return_value=fake_ok),
        patch.object(doctor, "_check_arm64_tcg", return_value=fake_ok),
        patch.object(doctor, "_check_native_ios", return_value=fake_ok),
        patch("simbox.doctor._check_device_rw", side_effect=[fake_kvm_fail, fake_ok]),
        patch("simbox.doctor._check_vulkan", return_value=(fake_ok, ())),
        patch("simbox.doctor._check_vm_storage", return_value=fake_ok),
    ):
        report = doctor.run_doctor(paths, profile_name="macos27-arm64")
    kvm_res = next(c for c in report.checks if c.name == "kvm")
    assert kvm_res.severity is doctor.Severity.WARN
    assert "not required for TCG profile" in kvm_res.summary


def test_drivers_read_set_toml_wraps_value_error(tmp_path: Path) -> None:
    toml_path = tmp_path / "set.toml"
    toml_path.write_text('name = "ok"\n', encoding="utf-8")
    with (
        patch("tomllib.loads", side_effect=ValueError("int digits exceeded")),
        pytest.raises(DriverError, match="Failed to parse"),
    ):
        drivers._read_set_toml_min_kernels(toml_path)


def test_paths_rejects_control_chars_and_handles_resolve_runtime_error(tmp_path: Path) -> None:
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / "vms.toml").write_text(
        '[[vm]]\nname = "bad"\ndir = "/tmp/vm\\u0007bell"\n', encoding="utf-8"
    )
    with pytest.raises(ValueError, match="control characters"):
        paths_mod.lookup_reims_vm_dir("bad", config_dir=cfg, data_dir=tmp_path / "data")

    sim_paths = SimboxPaths(home=tmp_path / "simbox")
    fake_ctl = tmp_path / "loop" / "bin" / "reims-ctl"
    fake_ctl.parent.mkdir(parents=True)
    fake_ctl.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_ctl.chmod(0o755)
    with (
        patch("simbox.paths.find_reims_ctl", return_value=fake_ctl),
        patch.object(Path, "resolve", side_effect=RuntimeError("symlink loop")),
    ):
        assert paths_mod.find_engine_tool("nonexistent-tool-xyz", sim_paths) is None


def test_profiles_recommend_resources_handles_huge_int_ram_overflow() -> None:
    prof = profiles.get_profile("macos26-x64")
    with pytest.raises(ProfileError, match="host_ram_gb must be a finite number > 0"):
        profiles.recommend_resources(prof, host_cpus=8, host_ram_gb=10**400)


def test_engine_install_lock_blocks_concurrent_and_rejects_symlink(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    paths.engine_dir.mkdir(parents=True)
    with (
        engine_install_locks(paths),
        pytest.raises(EngineInstallError, match="already in progress"),
        engine_install_locks(paths),
    ):
        pass

    real_dir = tmp_path / "real_engine"
    real_dir.mkdir()
    sym_paths = SimboxPaths(home=tmp_path / "sym_simbox")
    sym_paths.engine_dir.parent.mkdir(parents=True)
    os.symlink(real_dir, sym_paths.engine_dir)
    with (
        pytest.raises(EngineInstallError, match="Refusing symlinked engine directory"),
        engine_install_locks(sym_paths),
    ):
        pass


def test_guest_scripts_hardening_guards() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    debloat = (repo_root / "src/simbox/guest/debloat-macos.sh").read_text(encoding="utf-8")
    assert "PENDING_SIGNAL=0" in debloat
    assert "trap 'PENDING_SIGNAL=143' TERM" in debloat

    bootstrap = (repo_root / "src/simbox/guest/bootstrap-simulator.sh").read_text(encoding="utf-8")
    assert "available_ios_runtime_ids" in bootstrap
    assert '"bootstatus", sim_udid, "-b"' in bootstrap


def test_run_bounded_preserves_original_exception_when_sigterm_wait_times_out() -> None:
    script = "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(10)"
    with pytest.raises(subprocess.TimeoutExpired) as exc_info:
        subproc.run_bounded(
            [sys.executable, "-c", script],
            timeout=0.35,
            env=None,
            cwd=None,
            max_bytes=4096,
        )
    assert exc_info.value.timeout == pytest.approx(0.35)


def test_patches_scanner_handles_echo_esac_and_nested_case_in_cmd_subst() -> None:
    script = (
        'case "$OS/$ARCH" in\n'
        "  Linux/x86_64)\n"
        "    echo esac\n"
        '    probe=$(case "$x" in x) echo ok ;; esac)\n'
        "    QEMU_CONFIGURE=(--enable-kvm --enable-spice)\n"
        "    ;;\n"
        "esac\n"
    )
    patched, changed = patches.patch_install_ctl_disable_spice(script)
    assert changed is True
    assert "--disable-spice" in patched


def test_prebuilt_rejects_non_linux_host(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    with (
        patch("simbox.engine.prebuilt.platform.system", return_value="Darwin"),
        pytest.raises(EngineInstallError, match="Linux-only"),
    ):
        prebuilt.install_prebuilt_engine(paths)


def test_prebuilt_unlink_source_manifest_warns_instead_of_raising(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    (paths.engine_dir / "source-manifest.json").mkdir(parents=True)
    prebuilt._unlink_source_manifest(paths)


def test_source_build_run_checked_retains_tail_and_marks_truncation(tmp_path: Path) -> None:
    script = (
        "import sys; "
        "sys.stderr.write('x' * 50000); "
        "sys.stderr.write('FINAL_COMPILER_ERROR\\n'); "
        "sys.exit(1)"
    )
    with (
        patch.object(source_build, "_MAX_CHECKED_STREAM_BYTES", 4096),
        pytest.raises(SubprocessError) as exc_info,
    ):
        source_build._run_checked([sys.executable, "-c", script], cwd=tmp_path)
    assert "[earlier output truncated]" in exc_info.value.stderr
    assert "FINAL_COMPILER_ERROR" in exc_info.value.stderr


def test_legacy_source_lock_excludes_new_installers(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    paths.ensure_dirs()
    with (paths.engine_dir / ".source-install.lock").open("wb") as legacy:
        fcntl.flock(legacy, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with (
            pytest.raises(EngineInstallError, match="already in progress"),
            engine_install_locks(paths),
        ):
            pytest.fail("concurrent install entered the protected section")
    with engine_install_locks(paths):
        pass


def test_source_command_can_inherit_deleted_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cwd = tmp_path / "deleted"
    cwd.mkdir()
    with monkeypatch.context() as isolated:
        isolated.chdir(cwd)
        cwd.rmdir()
        completed = source_build._run_checked(["/bin/echo", "inherited"], timeout=5)
    assert completed.stdout.strip() == "inherited"


@pytest.mark.parametrize(
    "case",
    ["missing", "legacy", "wrong", "deep", "oversized", "symlink", "denied_lookup", "matching"],
)
def test_prebuilt_cache_requires_matching_manifest(
    tmp_path: Path, case: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    release_dir = paths.engine_releases_dir / "1.0.0"
    bin_dir = release_dir / "bin"
    bin_dir.mkdir(parents=True)
    ctl = bin_dir / "reims-ctl"
    ctl.write_text("#!/bin/sh\n", encoding="utf-8")
    ctl.chmod(0o755)

    release = ReleaseInfo(
        tag="v1.0.0",
        version="1.0.0",
        name="v1.0.0",
        archive_asset=ReleaseAsset(
            name="reims-1.0.0-linux-x86_64.tar.gz",
            download_url="https://github.com/org/repo/releases/download/v1.0.0/reims-1.0.0-linux-x86_64.tar.gz",
        ),
        checksums_asset=ReleaseAsset(
            name="SHA256SUMS",
            download_url="https://github.com/org/repo/releases/download/v1.0.0/SHA256SUMS",
        ),
    )

    manifest = release_dir / "engine-manifest.json"
    valid = json.dumps({"archive_name": release.archive_asset.name})
    if case == "denied_lookup":
        manifest.write_text(valid)
        target = ctl.rename(tmp_path / "executable")
        ctl.symlink_to(target)
        lstat = os.lstat
        denied = False

        def deny_once(path: str | Path, **kwargs: int) -> os.stat_result:
            nonlocal denied
            if path == ctl and not denied:
                denied = True
                raise PermissionError
            return lstat(path, **kwargs)

        monkeypatch.setattr(os, "lstat", deny_once)
    elif case == "symlink":
        target = tmp_path / "manifest"
        target.write_text(valid)
        manifest.symlink_to(target)
    elif case != "missing":
        manifest.write_text(
            {
                "legacy": '{"version":"1.0.0"}',
                "wrong": '{"archive_name":"reims-1.0.0-linux-arm64.tar.gz"}',
                "deep": "[" * 10000 + "]" * 10000,
                "oversized": valid + " " * 300000,
                "matching": valid,
            }[case]
        )
    with (
        patch("simbox.engine.prebuilt.platform.system", return_value="Linux"),
        patch("simbox.engine.prebuilt._normalize_host_arch", return_value="x86_64"),
        patch("simbox.engine.prebuilt.ensure_free_disk_space", return_value=None),
        patch("simbox.engine.prebuilt._fetch_releases", return_value=[]),
        patch("simbox.engine.prebuilt.select_prebuilt_release", return_value=release),
        patch("simbox.engine.prebuilt._download_to_file", side_effect=AssertionError),
    ):
        if case == "matching":
            prebuilt.install_prebuilt_engine(paths, force=False)
            assert paths.engine_current_link.resolve() == release_dir
        else:
            with pytest.raises(EngineInstallError, match="--force"):
                prebuilt.install_prebuilt_engine(paths, force=False)
            assert not paths.engine_current_link.is_symlink()


def test_prebuilt_extract_failure_cleans_staging_without_unbound_local(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    release = ReleaseInfo(
        tag="v1.0.0",
        version="1.0.0",
        name="v1.0.0",
        archive_asset=ReleaseAsset(
            name="reims-1.0.0-linux-x86_64.tar.gz",
            download_url="https://github.com/org/repo/releases/download/v1.0.0/reims-1.0.0-linux-x86_64.tar.gz",
        ),
        checksums_asset=ReleaseAsset(
            name="SHA256SUMS",
            download_url="https://github.com/org/repo/releases/download/v1.0.0/SHA256SUMS",
        ),
    )

    def fake_download(url: str, dest: Path, **_kwargs: object) -> Path:
        if dest.name == "SHA256SUMS":
            dest.write_text(
                "a" * 64 + "  reims-1.0.0-linux-x86_64.tar.gz\n",
                encoding="utf-8",
            )
        else:
            dest.write_bytes(b"not-a-tarball")
        return dest

    with (
        patch("simbox.engine.prebuilt.platform.system", return_value="Linux"),
        patch("simbox.engine.prebuilt._normalize_host_arch", return_value="x86_64"),
        patch("simbox.engine.prebuilt.ensure_free_disk_space", return_value=None),
        patch("simbox.engine.prebuilt._fetch_releases", return_value=[]),
        patch("simbox.engine.prebuilt.select_prebuilt_release", return_value=release),
        patch("simbox.engine.prebuilt._download_to_file", side_effect=fake_download),
        patch("simbox.engine.prebuilt.verify_sha256", return_value="a" * 64),
        patch(
            "simbox.engine.prebuilt.safe_extract_tar_gz",
            side_effect=EngineInstallError("corrupt archive"),
        ),
        pytest.raises(EngineInstallError, match="corrupt archive"),
    ):
        prebuilt.install_prebuilt_engine(paths)

    assert list(paths.engine_releases_dir.glob(".stage-*")) == []
