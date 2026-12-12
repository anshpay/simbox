from __future__ import annotations

import json
import socket
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from simbox.errors import DiskSpaceError, VmError
from simbox.paths import SimboxPaths
from simbox.profiles import get_profile
from simbox.vm import (
    EacsResult,
    VmManager,
    VmRecord,
    build_create_argv,
    get_vm_record,
    load_state,
    parse_snapshot_list,
    register_vm,
    unregister_vm,
    validate_snapshot_name,
    validate_vm_name,
)


def _install_fake_engine(paths: SimboxPaths) -> tuple[Path, Path]:
    bin_dir = paths.engine_current_link / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    reims_ctl = bin_dir / "reims-ctl"
    reims_restore = bin_dir / "reims-restore"
    for tool in (reims_ctl, reims_restore):
        tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        tool.chmod(0o755)
    return reims_ctl, reims_restore


def _completed(
    stdout: str = "", stderr: str = "", returncode: int = 0
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=["cmd"], returncode=returncode, stdout=stdout, stderr=stderr
    )


class TestValidators:
    @pytest.mark.parametrize("valid", ["mac", "mac27", "ios-dev_1.0", "A" * 64])
    def test_valid_vm_names(self, valid: str) -> None:
        assert validate_vm_name(valid) == valid

    @pytest.mark.parametrize(
        "invalid",
        ["", "-mac", "--help", "a/b", "a..b", "..", "has space", "bad\n", "A" * 65, ".hidden"],
    )
    def test_invalid_vm_names_rejected(self, invalid: str) -> None:
        with pytest.raises(VmError, match="Invalid VM name"):
            validate_vm_name(invalid)

    @pytest.mark.parametrize("valid", ["clean", "before update", "ios_27.2-rc1", "A" * 64])
    def test_valid_snapshot_names(self, valid: str) -> None:
        assert validate_snapshot_name(valid) == valid

    @pytest.mark.parametrize(
        "invalid",
        ["", "-snap", "a/b", "a..b", " leading", "trailing ", "bad\nline", "tab\there", "A" * 65],
    )
    def test_invalid_snapshot_names_rejected(self, invalid: str) -> None:
        with pytest.raises(VmError, match="Invalid snapshot name"):
            validate_snapshot_name(invalid)


class TestBuildCreateArgv:
    def test_macos27_arm64_defaults_and_overrides(self) -> None:
        profile = get_profile("macos27-arm64")
        reims_ctl = Path("/opt/engine/bin/reims-ctl")

        argv = build_create_argv(reims_ctl, "ios27", profile)
        assert argv == [
            "/opt/engine/bin/reims-ctl",
            "create",
            "ios27",
            "--ipsw",
            "latest",
            "--disk-size",
            "120G",
            "--cpus",
            "4",
            "--memory",
            "8G",
            "--resolution",
            "1280x800",
            "--ssh-port",
            "2222",
            "--forward",
            "tcp:127.0.0.1:8081-:8081",
            "--forward",
            "tcp:127.0.0.1:19000-:19000",
            "--forward",
            "tcp:127.0.0.1:19001-:19001",
        ]

        custom = build_create_argv(
            reims_ctl,
            "ios27-custom",
            profile,
            ipsw="/downloads/macOS27.ipsw",
            cpus=6,
            memory_gb=12,
            resolution="1920x1080",
            ssh_port=2299,
            network=False,
            start=True,
        )
        assert custom[custom.index("--ipsw") : custom.index("--ipsw") + 2] == [
            "--ipsw",
            "/downloads/macOS27.ipsw",
        ]
        assert custom[custom.index("--disk-size") : custom.index("--disk-size") + 2] == [
            "--disk-size",
            "120G",
        ]
        assert custom[custom.index("--cpus") : custom.index("--cpus") + 2] == ["--cpus", "6"]
        assert custom[custom.index("--memory") : custom.index("--memory") + 2] == [
            "--memory",
            "12G",
        ]
        assert custom[custom.index("--ssh-port") : custom.index("--ssh-port") + 2] == [
            "--ssh-port",
            "2299",
        ]
        assert custom[custom.index("--network") : custom.index("--network") + 2] == [
            "--network",
            "false",
        ]
        assert "--start" in custom

    def test_macos26_x64_default_and_offline(self) -> None:
        profile = get_profile("macos26-x64")
        reims_ctl = Path("/bin/reims-ctl")

        argv = build_create_argv(reims_ctl, "tahoe-vm", profile)
        assert argv[:9] == [
            "/bin/reims-ctl",
            "create",
            "tahoe-vm",
            "--macos",
            "tahoe",
            "--disk-size",
            "100G",
            "--prev-lang",
            "en-US:0",
        ]
        assert argv[argv.index("--ssh-port") : argv.index("--ssh-port") + 2] == [
            "--ssh-port",
            "2223",
        ]

        offline_argv = build_create_argv(
            reims_ctl,
            "tahoe-off",
            profile,
            macos="26.6.2",
            offline=True,
            network=False,
        )
        assert "--macos" in offline_argv and "26.6.2" in offline_argv
        assert "--disk-size" in offline_argv
        assert "--offline" in offline_argv
        assert offline_argv[
            offline_argv.index("--network") : offline_argv.index("--network") + 2
        ] == ["--network", "false"]

    def test_macos27_x64_hybrid_with_disk_and_opencore_omits_disk_size(self) -> None:
        profile = get_profile("macos27-x64-hybrid")
        reims_ctl = Path("/bin/reims-ctl")

        argv = build_create_argv(
            reims_ctl,
            "hybrid27",
            profile,
            disk=Path("/disks/mac27.qcow2"),
            opencore=Path("/disks/OpenCore.qcow2"),
        )
        assert argv[:7] == [
            "/bin/reims-ctl",
            "create",
            "hybrid27",
            "--disk",
            "/disks/mac27.qcow2",
            "--opencore",
            "/disks/OpenCore.qcow2",
        ]
        assert "--disk-size" not in argv
        assert "--prev-lang" not in argv
        assert argv[argv.index("--ssh-port") : argv.index("--ssh-port") + 2] == [
            "--ssh-port",
            "2224",
        ]

    def test_tilde_paths_expand_and_unexpandable_paths_raise_structured_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        profile = get_profile("macos27-x64-hybrid")
        ctl = Path("/bin/reims-ctl")

        monkeypatch.setenv("HOME", str(tmp_path))
        argv = build_create_argv(
            ctl,
            "tilde-vm",
            profile,
            disk=Path("~/mac27.qcow2"),
            opencore=Path("~/OpenCore.qcow2"),
        )
        assert argv[:6] == [
            "/bin/reims-ctl",
            "create",
            "tilde-vm",
            "--disk",
            str(tmp_path / "mac27.qcow2"),
            "--opencore",
        ]
        assert argv[6] == str(tmp_path / "OpenCore.qcow2")

        with (
            patch("pwd.getpwnam", side_effect=KeyError),
            pytest.raises(VmError, match="Invalid disk path"),
        ):
            build_create_argv(
                ctl,
                "tilde-vm",
                profile,
                disk=Path("~missing_user/mac27.qcow2"),
            )

    def test_rejects_mismatched_arch_flags_conflicts_and_option_injection(self) -> None:
        arm_profile = get_profile("macos27-arm64")
        x64_profile = get_profile("macos26-x64")
        ctl = Path("/bin/reims-ctl")

        # C4: ARM64 forbids --disk
        with pytest.raises(VmError, match="--disk is not supported for ARM64"):
            build_create_argv(ctl, "vm1", arm_profile, disk=Path("/vms/premade.img"))
        with pytest.raises(VmError, match="--opencore"):
            build_create_argv(ctl, "vm1", arm_profile, opencore=Path("/oc.qcow2"))
        with pytest.raises(VmError, match="--macos"):
            build_create_argv(ctl, "vm1", arm_profile, macos="tahoe")
        with pytest.raises(VmError, match="--macos and --offline"):
            build_create_argv(ctl, "vm1", arm_profile, offline=True)

        # I4: x86_64 conflicts
        with pytest.raises(VmError, match="--ipsw"):
            build_create_argv(ctl, "vm1", x64_profile, ipsw="latest")
        with pytest.raises(VmError, match="Cannot combine --disk with --macos or --offline"):
            build_create_argv(ctl, "vm1", x64_profile, disk=Path("/d.qcow2"), macos="tahoe")
        with pytest.raises(VmError, match="Cannot combine --disk with --macos or --offline"):
            build_create_argv(ctl, "vm1", x64_profile, disk=Path("/d.qcow2"), offline=True)

        # Resolution & control-char & port collision validation
        with pytest.raises(VmError, match="Invalid resolution"):
            build_create_argv(ctl, "vm1", arm_profile, resolution="bad")
        with pytest.raises(VmError, match="Invalid resolution"):
            build_create_argv(ctl, "vm1", arm_profile, resolution="1x1")
        with pytest.raises(VmError, match="Invalid ipsw"):
            build_create_argv(ctl, "vm1", arm_profile, ipsw="--inject")
        with pytest.raises(VmError, match="Invalid ipsw"):
            build_create_argv(ctl, "vm1", arm_profile, ipsw="latest\x07")
        with pytest.raises(VmError, match="Invalid disk path"):
            build_create_argv(ctl, "vm1", x64_profile, disk=Path("/tmp/bad\x00.qcow2"))
        with pytest.raises(VmError, match="cpus must be an integer"):
            build_create_argv(ctl, "vm1", arm_profile, cpus=0)
        with pytest.raises(VmError, match="conflicts with profile forward"):
            build_create_argv(ctl, "vm1", arm_profile, ssh_port=8081)


class TestStateStore:
    def test_register_get_unregister_roundtrip_and_lockfile(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        assert load_state(paths) == {"version": 1, "vms": {}}
        assert get_vm_record(paths, "mac27") is None

        rec = VmRecord(
            name="mac27",
            profile="macos27-arm64",
            arch="arm64",
            ssh_port=2222,
            ssh_user="simbox",
            forwards=("tcp:127.0.0.1:8081-:8081",),
            created_at="2026-12-08T00:00:00+00:00",
            notes="dev box",
        )
        register_vm(paths, rec)
        assert paths.state_file.with_suffix(".lock").is_file()
        loaded = get_vm_record(paths, "mac27")
        assert loaded == rec

        assert unregister_vm(paths, "mac27") is True
        assert unregister_vm(paths, "mac27") is False
        assert get_vm_record(paths, "mac27") is None

    def test_corrupted_state_and_bad_version_raise_vm_error(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        paths.state_file.parent.mkdir(parents=True, exist_ok=True)
        paths.state_file.write_text("{corrupt", encoding="utf-8")
        with pytest.raises(VmError, match="Failed to read simbox state file"):
            load_state(paths)

        for bad_version in (True, "1", 0, -1, None):
            paths.state_file.write_text(
                json.dumps({"version": bad_version, "vms": {}}), encoding="utf-8"
            )
            with pytest.raises(VmError, match="Invalid 'version'"):
                load_state(paths)

    def test_vm_record_from_dict_rejects_malformed_types(self) -> None:
        base = {
            "name": "ios27",
            "profile": "macos27-arm64",
            "arch": "arm64",
            "ssh_port": 2222,
            "ssh_user": "simbox",
            "forwards": [],
        }

        with pytest.raises(VmError, match="ssh_port"):
            VmRecord.from_dict({**base, "ssh_port": True})
        with pytest.raises(VmError, match="ssh_port"):
            VmRecord.from_dict({**base, "ssh_port": "2222"})
        with pytest.raises(VmError, match="forwards"):
            VmRecord.from_dict({**base, "forwards": "tcp:127.0.0.1:8081-:8081"})
        with pytest.raises(VmError, match="forwards"):
            VmRecord.from_dict({**base, "forwards": b"bytes"})
        with pytest.raises(VmError, match="Invalid SSH username"):
            VmRecord.from_dict({**base, "ssh_user": "-oProxyCommand=id"})
        with pytest.raises(VmError, match="Invalid SSH username"):
            VmRecord.from_dict({**base, "ssh_user": "Bad User"})


class TestVmManager:
    def test_reims_dirs_honor_env_and_vms_toml(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        mgr = VmManager(paths)

        custom_data = tmp_path / "reims-data"
        custom_cfg = tmp_path / "reims-cfg"
        custom_vm = tmp_path / "custom-vms" / "ios27"
        custom_cfg.mkdir()
        (custom_cfg / "vms.toml").write_text(
            f'[[vm]]\nname = "ios27"\ndir = "{custom_vm}"\n',
            encoding="utf-8",
        )

        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(custom_data))
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", str(custom_cfg))
        assert mgr.reims_data_dir() == custom_data
        assert mgr.reims_config_dir() == custom_cfg
        assert mgr.vm_dir("ios27") == custom_vm
        assert mgr.vm_dir("unlisted") == custom_data / "vms" / "unlisted"

        # Relative XDG_DATA_HOME / XDG_CONFIG_HOME must be ignored (fallback to ~/.local/share).
        monkeypatch.delenv("REIMS_CTL_DATA_DIR", raising=False)
        monkeypatch.delenv("REIMS_CTL_CONFIG_DIR", raising=False)
        monkeypatch.setenv("XDG_DATA_HOME", "relative/data")
        monkeypatch.setenv("XDG_CONFIG_HOME", "relative/cfg")
        assert mgr.reims_data_dir() == Path.home() / ".local" / "share" / "reims-ctl"
        assert mgr.reims_config_dir() == Path.home() / ".config" / "reims-ctl"

    def test_create_vm_checks_disk_and_registers_record(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        reims_ctl, _ = _install_fake_engine(paths)
        mgr = VmManager(paths)

        low_disk = SimpleNamespace(free=10 * 1024**3)
        with (
            patch("simbox.vm.shutil.disk_usage", return_value=low_disk),
            pytest.raises(DiskSpaceError, match="Insufficient free disk space"),
        ):
            mgr.create_vm("ios27", "macos27-arm64")

        ample_disk = SimpleNamespace(free=200 * 1024**3)
        with (
            patch("simbox.vm.shutil.disk_usage", return_value=ample_disk),
            patch("simbox.vm.subprocess.run", return_value=_completed("created")) as mock_run,
        ):
            rec = mgr.create_vm(
                "ios27",
                "macos27-arm64",
                ipsw="latest",
                ssh_port=2244,
                ssh_user="devuser",
            )

        assert rec.name == "ios27"
        assert rec.profile == "macos27-arm64"
        assert rec.ssh_port == 2244
        assert rec.ssh_user == "devuser"
        assert get_vm_record(paths, "ios27") == rec

        called_argv = mock_run.call_args.args[0]
        assert called_argv[0] == str(reims_ctl)
        assert called_argv[1:3] == ["create", "ios27"]
        assert "--ssh-port" in called_argv and "2244" in called_argv
        assert mock_run.call_args.kwargs["env"]["LC_ALL"] == "C"

    def test_list_vms_preserves_state_and_dir_from_reims(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        _install_fake_engine(paths)
        register_vm(
            paths,
            VmRecord(name="ios27", profile="macos27-arm64", arch="arm64", ssh_port=2222),
        )
        register_vm(
            paths,
            VmRecord(name="orphaned", profile="macos26-x64", arch="x86_64", ssh_port=2223),
        )
        mgr = VmManager(paths)
        reims_json = json.dumps(
            [
                {"name": "ios27", "dir": "/vms/ios27", "state": "paused", "pid": 1234},
                {"name": "manual-vm", "dir": "/vms/manual-vm", "state": "broken", "pid": None},
            ]
        )
        with patch("simbox.vm.subprocess.run", return_value=_completed(reims_json)):
            vms = mgr.list_vms()

        by_name = {v["name"]: v for v in vms}
        assert by_name["ios27"]["state"] == "paused"
        assert by_name["ios27"]["running"] is False
        assert by_name["ios27"]["dir"] == "/vms/ios27"
        assert by_name["ios27"]["registered"] is True
        assert by_name["manual-vm"]["state"] == "broken"
        assert by_name["manual-vm"]["dir"] == "/vms/manual-vm"
        assert by_name["manual-vm"]["registered"] is False
        assert by_name["orphaned"]["present_in_reims"] is False
        assert by_name["orphaned"]["state"] == "missing"

    def test_lifecycle_set_extra_args_stop_zero_timeout_and_snapshots(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        reims_ctl, _ = _install_fake_engine(paths)
        register_vm(
            paths,
            VmRecord(name="mac1", profile="macos26-x64", arch="x86_64", ssh_port=2223),
        )
        mgr = VmManager(paths)

        calls: list[tuple[list[str], float | None]] = []

        def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append((argv, kwargs.get("timeout")))  # type: ignore[arg-type]
            return _completed("ok\n")

        with patch("simbox.vm.subprocess.run", side_effect=fake_run):
            mgr.show_vm("mac1")
            mgr.start_vm("mac1", headless=True)
            mgr.stop_vm("mac1", force=True, timeout=30)
            mgr.stop_vm("mac1", timeout=0)
            mgr.resume_vm("mac1")
            mgr.set_extra_args("mac1", "-serial stdio")
            mgr.eject_installer("mac1")
            mgr.dump_command("mac1", output=tmp_path / "run.sh")
            mgr.snapshot_list("mac1")
            mgr.snapshot_take("mac1", "clean base")
            mgr.snapshot_restore("mac1", "clean base")
            mgr.snapshot_delete("mac1", "clean base")
            mgr.delete_vm("mac1", keep_files=True)

        assert [c[0] for c in calls] == [
            [str(reims_ctl), "show", "mac1"],
            [str(reims_ctl), "start", "--headless", "mac1"],
            [str(reims_ctl), "stop", "--force", "--timeout", "30", "mac1"],
            [str(reims_ctl), "stop", "--timeout", "0", "mac1"],
            [str(reims_ctl), "resume", "mac1"],
            [str(reims_ctl), "set", "mac1", "--extra-args", "-serial stdio"],
            [str(reims_ctl), "eject", "mac1"],
            [str(reims_ctl), "command", "--output", str(tmp_path / "run.sh"), "mac1"],
            [str(reims_ctl), "snapshot", "list", "mac1"],
            [str(reims_ctl), "snapshot", "take", "mac1", "clean base"],
            [str(reims_ctl), "snapshot", "restore", "--yes", "mac1", "clean base"],
            [str(reims_ctl), "snapshot", "delete", "--yes", "mac1", "clean base"],
            [str(reims_ctl), "delete", "--yes", "--keep-files", "mac1"],
        ]
        # stop_vm(..., timeout=0) must pass timeout=None to subprocess.run (indefinite wait).
        assert calls[3][1] is None
        assert get_vm_record(paths, "mac1") is None

        with pytest.raises(VmError, match="Invalid extra_args"):
            mgr.set_extra_args("mac1", "-serial\nstdio")

    def test_finish_eacs_handles_success_exit1_retry_and_hard_failures(
        self, tmp_path: Path
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        _, reims_restore = _install_fake_engine(paths)
        mgr = VmManager(paths)

        with pytest.raises(VmError, match="VM directory not found"):
            mgr.finish_eacs("arm27")

        vm_dir = mgr.vm_dir("arm27")
        vm_dir.mkdir(parents=True)

        # Success (returncode=0)
        with patch(
            "simbox.vm.subprocess.run",
            return_value=_completed("VM is ready for Setup Assistant.\n"),
        ) as mock_run:
            res = mgr.finish_eacs("arm27")
        assert isinstance(res, EacsResult)
        assert res.completed is True
        assert res.needs_another_boot is False
        assert "Setup Assistant" in res.message
        assert mock_run.call_args.args[0] == [
            str(reims_restore),
            "finish-eacs",
            "--",
            str(vm_dir.resolve()),
        ]

        # Real reims-restore exit code 1 retry (Preboot request left behind)
        preboot_retry = (
            "Error: macOS's first boot made its Data volume but left the request for it on "
            "Preboot (UUID/var/db), so the next boot makes it again (try 1 of 3): the VM is "
            "ready for that boot, so boot it once more, until macOS has made its Data volume "
            "and reset, then finish again\n"
        )
        with patch(
            "simbox.vm.subprocess.run",
            return_value=_completed(stdout="", stderr=preboot_retry, returncode=1),
        ):
            retry_res = mgr.finish_eacs("arm27")
        assert retry_res.completed is False
        assert retry_res.needs_another_boot is True
        assert "NOTE: macOS requested another first boot" in retry_res.message
        assert "simbox vm start arm27" in retry_res.message

        # Real reims-restore exit code 1 retry (recoveryOS / Data volume failed, try 1 of 3)
        data_vol_retry = (
            "Error: macOS's first boot failed to make its Data volume (its installer asked for "
            "recoveryOS; try 1 of 3): the VM is back as the restore left it, so boot it once "
            "more, until macOS has made its Data volume and reset, then finish again\n"
        )
        with patch(
            "simbox.vm.subprocess.run",
            return_value=_completed(stdout="", stderr=data_vol_retry, returncode=1),
        ):
            retry_res2 = mgr.finish_eacs("arm27")
        assert retry_res2.completed is False
        assert retry_res2.needs_another_boot is True

        # Exhausted tries (hard failure: must raise VmError, NOT report retry!)
        exhausted = (
            "Error: macOS's first boot failed to make its Data volume in all 3 tries "
            "(its installer asked for recoveryOS each time): restore the VM again\n"
        )
        with (
            patch(
                "simbox.vm.subprocess.run",
                return_value=_completed(stdout="", stderr=exhausted, returncode=1),
            ),
            pytest.raises(VmError, match="failed \\(exit 1\\)"),
        ):
            mgr.finish_eacs("arm27")

        # Generic error (hard failure)
        with (
            patch(
                "simbox.vm.subprocess.run",
                return_value=_completed(
                    stdout="", stderr="Error: disk.img missing\n", returncode=1
                ),
            ),
            pytest.raises(VmError, match=r"disk\.img missing"),
        ):
            mgr.finish_eacs("arm27")

    def test_qmp_wrapper_methods_delegate_cleanly(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        mgr = VmManager(paths)
        with tempfile.TemporaryDirectory(prefix="sbx-") as td:
            reims_dir = Path(td) / "rc"
            monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_dir))
            vm_dir = mgr.vm_dir("arm27")
            vm_dir.mkdir(parents=True)
            qmp_sock = vm_dir / "qmp.sock"

            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                srv.bind(str(qmp_sock))
                srv.listen(1)

                fake_qmp = MagicMock()
                fake_qmp.__enter__.return_value = fake_qmp
                fake_qmp.query_status.return_value = {"running": False, "status": "paused"}
                fake_qmp.screendump.return_value = tmp_path / "shot.png"

                with patch("simbox.vm.QmpClient", return_value=fake_qmp):
                    assert mgr.pause_vm_qmp("arm27") == {"running": False, "status": "paused"}
                    fake_qmp.pause.assert_called_once()

                    fake_qmp.query_status.return_value = {"running": True, "status": "running"}
                    assert mgr.resume_vm_qmp("arm27") == {"running": True, "status": "running"}
                    fake_qmp.resume.assert_called_once()

                    saved = mgr.screendump_vm("arm27", tmp_path / "shot.png", fmt="png")
                    assert saved == tmp_path / "shot.png"
            finally:
                srv.close()
                qmp_sock.unlink(missing_ok=True)

    def test_parse_snapshot_list_matches_real_reims_ctl_output(self) -> None:
        empty_output = (
            "ios27 has no snapshots: reims-ctl snapshot take ios27 takes one\n"
            "not in snapshots: ~/external.qcow2 (used in place, outside the VM's directory)\n"
        )
        assert parse_snapshot_list(empty_output) == []

        real_output = (
            "name                   taken                space\n"
            "clean-install          2026-12-08 10:00:05  4.2 GiB\n"
            "before   the   update  2026-12-08 11:30:42  12.8 GiB (internal)\n"
            "not in snapshots: /dev/nvme1n1 (a disk of this host's, given whole)\n"
        )
        snaps = parse_snapshot_list(real_output)
        assert len(snaps) == 2
        assert snaps[0].name == "clean-install"
        assert snaps[0].created_at == "2026-12-08 10:00:05"
        assert snaps[0].size == "4.2 GiB"
        assert snaps[1].name == "before   the   update"
        assert snaps[1].created_at == "2026-12-08 11:30:42"
        assert snaps[1].size == "12.8 GiB (internal)"

    def test_state_lock_does_not_mask_inner_oserror(self, tmp_path: Path) -> None:
        from simbox.vm import _state_lock, _validate_cli_value

        paths = SimboxPaths(home=tmp_path / "simbox")
        with pytest.raises(PermissionError, match="inner error"), _state_lock(paths):
            raise PermissionError("inner error")

        with pytest.raises(VmError, match="Invalid ipsw value"):
            _validate_cli_value("   ", "ipsw")

        embedded_ts = (
            "name  taken  space\nsnap  2026-01-01 00:00:00  2026-12-08 11:30:42  2.0 GiB\n"
        )
        parsed = parse_snapshot_list(embedded_ts)
        assert len(parsed) == 1
        assert parsed[0].name == "snap  2026-01-01 00:00:00"
        assert parsed[0].created_at == "2026-12-08 11:30:42"
        assert parsed[0].size == "2.0 GiB"

    def test_vm_lifecycle_hooks_close_ssh_masters_for_registered_port(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        _install_fake_engine(paths)
        register_vm(
            paths,
            VmRecord(name="mac27", profile="macos27-arm64", arch="arm64", ssh_port=2255),
        )
        mgr = VmManager(paths)

        fake_qmp = MagicMock()
        fake_qmp.__enter__.return_value = fake_qmp
        fake_qmp.query_status.return_value = {"running": False, "status": "paused"}

        with (
            patch("simbox.vm.subprocess.run", return_value=_completed("ok\n")),
            patch("simbox.vm.discover_qmp_socket", return_value=tmp_path / "qmp.sock"),
            patch("simbox.vm.QmpClient", return_value=fake_qmp),
            patch("simbox.ssh.close_ssh_masters_for_port") as mock_close,
        ):
            mgr.stop_vm("mac27")
            mgr.pause_vm_qmp("mac27")
            mgr.snapshot_take("mac27", "s1")
            mgr.snapshot_restore("mac27", "s1")
            mgr.delete_vm("mac27")

        assert mock_close.call_count == 5
        assert all(c.args == (2255,) for c in mock_close.call_args_list)
        assert get_vm_record(paths, "mac27") is None

        # Best-effort cleanup failure must never fail the primary VM operation.
        register_vm(
            paths,
            VmRecord(name="mac27b", profile="macos27-arm64", arch="arm64", ssh_port=2256),
        )
        with (
            patch("simbox.vm.subprocess.run", return_value=_completed("ok\n")),
            patch(
                "simbox.ssh.close_ssh_masters_for_port",
                side_effect=RuntimeError("cleanup boom"),
            ),
        ):
            assert mgr.stop_vm("mac27b") == "ok\n"

    def test_unregistered_vm_resolves_ssh_port_from_vm_toml_and_pre_resolves_before_delete(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        _install_fake_engine(paths)
        reims_data = tmp_path / "reims-data"
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))
        mgr = VmManager(paths)

        # Create an unregistered (reims-only) VM with vm.toml defining [network] ssh_port.
        vm_dir = mgr.vm_dir("reims-only")
        vm_dir.mkdir(parents=True)
        vm_toml = vm_dir / "vm.toml"
        vm_toml.write_text("[network]\nssh_port = 2277\n", encoding="utf-8")
        assert get_vm_record(paths, "reims-only") is None

        fake_qmp = MagicMock()
        fake_qmp.__enter__.return_value = fake_qmp
        fake_qmp.query_status.return_value = {"running": False, "status": "paused"}

        with (
            patch("simbox.vm.subprocess.run", return_value=_completed("ok\n")),
            patch("simbox.vm.discover_qmp_socket", return_value=tmp_path / "qmp.sock"),
            patch("simbox.vm.QmpClient", return_value=fake_qmp),
            patch("simbox.ssh.close_ssh_masters_for_port") as mock_close,
        ):
            mgr.stop_vm("reims-only")
            mgr.pause_vm_qmp("reims-only")
            mgr.snapshot_take("reims-only", "s1")
            mgr.snapshot_restore("reims-only", "s1")

        assert mock_close.call_count == 4
        assert all(c.args == (2277,) for c in mock_close.call_args_list)

        # delete_vm must resolve ssh_port BEFORE reims-ctl delete removes vm.toml!
        def fake_delete_run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            if "delete" in argv:
                vm_toml.unlink()
            return _completed("deleted\n")

        with (
            patch("simbox.vm.subprocess.run", side_effect=fake_delete_run),
            patch("simbox.ssh.close_ssh_masters_for_port") as mock_close_del,
        ):
            assert mgr.delete_vm("reims-only") == "deleted\n"
        assert not vm_toml.exists()
        mock_close_del.assert_called_once_with(2277)

        # Invalid or missing vm.toml values (bool, out-of-range, malformed, non-UTF-8) are ignored
        # cleanly without crashing lifecycle operations.
        for bad_toml in (
            b"[network]\nssh_port = true\n",
            b"[network]\nssh_port = 0\n",
            b"[network]\nssh_port = 70000\n",
            b"not = [valid toml",
            b"\xff\xfe[network]\nssh_port = 2277\n",
            None,
        ):
            if bad_toml is None:
                vm_toml.unlink(missing_ok=True)
            else:
                vm_toml.write_bytes(bad_toml)
            with (
                patch("simbox.vm.subprocess.run", return_value=_completed("ok\n")),
                patch("simbox.vm.discover_qmp_socket", return_value=tmp_path / "qmp.sock"),
                patch("simbox.vm.QmpClient", return_value=fake_qmp),
                patch("simbox.ssh.close_ssh_masters_for_port") as mock_noop,
            ):
                assert mgr.stop_vm("reims-only") == "ok\n"
                mgr.pause_vm_qmp("reims-only")
                assert mgr.snapshot_take("reims-only", "s1") == "ok\n"
                assert mgr.snapshot_restore("reims-only", "s1") == "ok\n"
                assert mgr.delete_vm("reims-only") == "ok\n"
            mock_noop.assert_not_called()

        # Unexpected exception during port resolution inside _close_vm_ssh_masters or delete_vm
        # must remain best-effort and never crash primary VM operations.
        with (
            patch("simbox.vm.subprocess.run", return_value=_completed("ok\n")),
            patch.object(mgr, "_resolve_vm_ssh_port", side_effect=RuntimeError("port probe boom")),
        ):
            assert mgr.stop_vm("reims-only") == "ok\n"
            assert mgr.delete_vm("reims-only") == "ok\n"

    @pytest.mark.parametrize("enabled", [True, False])
    def test_snapshot_restore_only_closes_pre_restore_port(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, enabled: bool
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        _install_fake_engine(paths)
        reims_data = tmp_path / "reims-data"
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))
        mgr = VmManager(paths)

        vm_dir = mgr.vm_dir("reims-only")
        vm_dir.mkdir(parents=True)
        vm_toml = vm_dir / "vm.toml"
        vm_toml.write_text(
            f"[network]\nenabled = {str(enabled).lower()}\nssh_port = 2277\n", encoding="utf-8"
        )
        assert get_vm_record(paths, "reims-only") is None

        def fake_restore_run(
            argv: list[str], **_kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            if "restore" in argv:
                # The snapshot puts back an older vm.toml with a different ssh_port.
                vm_toml.write_text("[network]\nssh_port = 2288\n", encoding="utf-8")
            return _completed("restored\n")

        with (
            patch("simbox.vm.subprocess.run", side_effect=fake_restore_run),
            patch("simbox.ssh.close_ssh_masters_for_port") as mock_close,
        ):
            assert mgr.snapshot_restore("reims-only", "before-update") == "restored\n"

        # The stale ControlMaster belongs to the port in use during the restore.
        if enabled:
            mock_close.assert_called_once_with(2277)
        else:
            mock_close.assert_not_called()


class TestWave2VmLifecycle:
    def test_set_vm_options_builds_atomic_command_and_validates(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        _install_fake_engine(paths)
        mgr = VmManager(paths)

        with patch("simbox.vm.subprocess.run", return_value=_completed("updated\n")) as mock_run:
            out = mgr.set_vm_options(
                "macos26",
                cpus=4,
                memory_gb=8,
                disk_controller="virtio",
                log_level="warn,reims_vgpu_vulkan::rt_platform=info",
                env_vars={"MESA_SHADER_CACHE_MAX_SIZE": "4G", "CLEAR_VAR": ""},
            )
        assert out == "updated\n"
        argv = mock_run.call_args.args[0]
        assert argv[1:3] == ["set", "macos26"]
        assert "--cpus" in argv and argv[argv.index("--cpus") + 1] == "4"
        assert "--memory" in argv and argv[argv.index("--memory") + 1] == "8G"
        assert "--disk-controller" in argv and argv[argv.index("--disk-controller") + 1] == "virtio"
        assert "--log-level" in argv
        assert "--env" in argv
        assert "MESA_SHADER_CACHE_MAX_SIZE=4G" in argv
        assert "CLEAR_VAR=" in argv

        with pytest.raises(VmError, match="At least one VM option"):
            mgr.set_vm_options("macos26")
        with pytest.raises(VmError, match="cpus"):
            mgr.set_vm_options("macos26", cpus=True)  # type: ignore[arg-type]
        with pytest.raises(VmError, match="memory_gb"):
            mgr.set_vm_options("macos26", memory_gb=0)
        with pytest.raises(VmError, match="disk_controller"):
            mgr.set_vm_options("macos26", disk_controller="scsi")
        with pytest.raises(VmError, match="log_level"):
            mgr.set_vm_options("macos26", log_level="--evil")
        with pytest.raises(VmError, match="environment variable name"):
            mgr.set_vm_options("macos26", env_vars={"1BAD": "val"})
        with pytest.raises(VmError, match="environment variable value"):
            mgr.set_vm_options("macos26", env_vars={"GOOD": "bad\nval"})

    def test_standby_and_wake_paused_running_stopped_and_pin_wait_ssh(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.errors import QmpError
        from simbox.iphone import SshConfig
        from simbox.optimize import PinResult

        paths = SimboxPaths(home=tmp_path / "simbox")
        _install_fake_engine(paths)
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims"))
        mgr = VmManager(paths)
        mgr.vm_dir("macos26").mkdir(parents=True)

        fake_qmp = MagicMock()
        fake_qmp.__enter__.return_value = fake_qmp
        fake_qmp.query_status.return_value = {"running": False, "status": "paused"}

        # 1. standby_vm pauses via QMP and returns timing metadata
        with patch.object(mgr, "qmp_session", return_value=fake_qmp):
            sb = mgr.standby_vm("macos26")
        assert sb["vm_name"] == "macos26"
        assert sb["status"] == "paused"
        assert sb["running"] is False
        assert sb["elapsed_ms"] >= 0.0

        # 2. wake_vm on paused VM resumes via QMP and pins when requested
        fake_qmp_paused = MagicMock()
        fake_qmp_paused.__enter__.return_value = fake_qmp_paused
        fake_qmp_paused.query_status.side_effect = [
            {"running": False, "status": "paused"},
            {"running": True, "status": "running"},
        ]
        fake_pin = PinResult("macos26", 1234, {0: 0, 1: 1}, 2, (2, 3))
        ssh_cfg = SshConfig(host="127.0.0.1", port=2223, user="simbox")

        with (
            patch("simbox.vm.resolve_live_vm_pid", return_value=1234),
            patch.object(mgr, "qmp_session", return_value=fake_qmp_paused),
            patch("simbox.vm.pin_vm_threads", return_value=fake_pin),
            patch("simbox.iphone.GuestSshClient.wait_ready", return_value=True),
        ):
            res = mgr.wake_vm("macos26", wait_ssh=True, ssh_config=ssh_cfg, pin=True)
        assert res.action == "resumed"
        assert res.pinned is True
        assert res.pin_result is not None and res.pin_result["pid"] == 1234
        assert res.ssh_ready_ms is not None and res.ssh_ready_ms >= 0.0
        fake_qmp_paused.resume.assert_called_once()

        # 3. wake_vm on already running VM does not call resume or start
        fake_qmp_running = MagicMock()
        fake_qmp_running.__enter__.return_value = fake_qmp_running
        fake_qmp_running.query_status.return_value = {"running": True, "status": "running"}
        with (
            patch("simbox.vm.resolve_live_vm_pid", return_value=1234),
            patch.object(mgr, "qmp_session", return_value=fake_qmp_running),
        ):
            res_run = mgr.wake_vm("macos26")
        assert res_run.action == "already_running"
        fake_qmp_running.resume.assert_not_called()

        # 4. wake_vm on stopped VM starts it (headless by default) with remaining timeout budget
        with (
            patch("simbox.vm.resolve_live_vm_pid", return_value=None),
            patch.object(mgr, "qmp_session", side_effect=QmpError("no socket")),
            patch.object(mgr, "start_vm", return_value="started\n") as mock_start,
        ):
            res_start = mgr.wake_vm("macos26", headless=True, timeout=45.0)
        assert res_start.action == "started"
        mock_start.assert_called_once()
        assert mock_start.call_args.args == ("macos26",)
        assert mock_start.call_args.kwargs["headless"] is True
        assert 0.0 < mock_start.call_args.kwargs["timeout"] <= 45.0

        # 5. wake_vm rejects huge int OverflowError, bool, NaN, Inf, <=0, and missing ssh_config
        for bad_timeout in (True, False, 0, -5.0, float("nan"), float("inf"), 10**5000):
            with pytest.raises(VmError):
                mgr.wake_vm("macos26", timeout=bad_timeout)  # type: ignore[arg-type]
        with pytest.raises(VmError, match="wait_ssh=True requires ssh_config"):
            mgr.wake_vm("macos26", wait_ssh=True)

        # 6. start_vm(..., pin=True) pins threads after starting
        with (
            patch("simbox.vm.subprocess.run", return_value=_completed("started\n")),
            patch("simbox.vm.pin_vm_threads", return_value=fake_pin) as mock_pin,
        ):
            assert mgr.start_vm("macos26", headless=True, pin=True) == "started\n"
        mock_pin.assert_called_once()

    def test_wake_vm_strict_timeout_runstate_qmp_reuse_contention_ssh_timeout_and_pin_context(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.errors import QmpError
        from simbox.iphone import SshConfig
        from simbox.optimize import PinResult

        paths = SimboxPaths(home=tmp_path / "simbox")
        _install_fake_engine(paths)
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims"))
        mgr = VmManager(paths)
        mgr.vm_dir("macos26").mkdir(parents=True)
        fake_pin = PinResult("macos26", 1234, {0: 0, 1: 1}, 2, (2, 3))
        ssh_cfg = SshConfig(host="127.0.0.1", port=2223, user="simbox")

        # 1. Strict small timeout (0.05s) is NOT clamped upward to 0.5s
        seen_qmp_timeouts: list[float] = []
        fake_qmp_fast = MagicMock()
        fake_qmp_fast.__enter__.return_value = fake_qmp_fast
        fake_qmp_fast.query_status.return_value = {"running": True, "status": "running"}

        def capture_qmp(name: str, *, timeout: float = 10.0) -> MagicMock:
            seen_qmp_timeouts.append(timeout)
            return fake_qmp_fast

        with patch.object(mgr, "qmp_session", side_effect=capture_qmp):
            mgr.wake_vm("macos26", timeout=0.05)
        assert len(seen_qmp_timeouts) == 1
        assert 0.0 < seen_qmp_timeouts[0] <= 0.05

        # 2. Non-resumable RunStates raise descriptive VmError without calling resume()
        for bad_state in ("shutdown", "guest-panicked", "internal-error", "io-error", "suspended"):
            bad_qmp = MagicMock()
            bad_qmp.__enter__.return_value = bad_qmp
            bad_qmp.query_status.return_value = {"running": False, "status": bad_state}
            with (
                patch.object(mgr, "qmp_session", return_value=bad_qmp),
                pytest.raises(VmError, match=f"non-resumable QMP state '{bad_state}'"),
            ):
                mgr.wake_vm("macos26")
            bad_qmp.resume.assert_not_called()

        # prelaunch IS resumable
        prelaunch_qmp = MagicMock()
        prelaunch_qmp.__enter__.return_value = prelaunch_qmp
        prelaunch_qmp.query_status.side_effect = [
            {"running": False, "status": "prelaunch"},
            {"running": True, "status": "running"},
        ]
        with patch.object(mgr, "qmp_session", return_value=prelaunch_qmp):
            res_pre = mgr.wake_vm("macos26")
        assert res_pre.action == "resumed"
        prelaunch_qmp.resume.assert_called_once()

        # 3. QMP contention with live PID re-checked inside except QmpError re-raises QmpError
        with (
            patch.object(mgr, "qmp_session", side_effect=QmpError("QMP busy")),
            patch("simbox.vm.resolve_live_vm_pid", return_value=4242),
            patch.object(mgr, "start_vm") as mock_start,
            pytest.raises(QmpError, match="QMP busy"),
        ):
            mgr.wake_vm("macos26")
        mock_start.assert_not_called()

        # 4. Reused QMP session on resume+pin (opens only ONE qmp_session and passes qmp=...)
        reuse_qmp = MagicMock()
        reuse_qmp.__enter__.return_value = reuse_qmp
        reuse_qmp.query_status.side_effect = [
            {"running": False, "status": "paused"},
            {"running": True, "status": "running"},
        ]
        with (
            patch.object(mgr, "qmp_session", return_value=reuse_qmp) as mock_qmp_sess,
            patch("simbox.vm.pin_vm_threads", return_value=fake_pin) as mock_pin,
        ):
            res_reuse = mgr.wake_vm("macos26", pin=True, timeout=15.0)
        assert res_reuse.action == "resumed"
        assert res_reuse.pinned is True
        mock_qmp_sess.assert_called_once()
        mock_pin.assert_called_once()
        assert mock_pin.call_args.kwargs["qmp"] is reuse_qmp
        assert 0.0 < mock_pin.call_args.kwargs["qmp_timeout"] <= 15.0

        # 5. wait_ssh timeout raises VmError
        with (
            patch.object(mgr, "qmp_session", return_value=fake_qmp_fast),
            patch("simbox.iphone.GuestSshClient.wait_ready", return_value=False),
            pytest.raises(VmError, match="Timed out waiting for SSH"),
        ):
            mgr.wake_vm("macos26", wait_ssh=True, ssh_config=ssh_cfg, timeout=5.0)

        # 6. Post-start pin failures include clear context in both start_vm and wake_vm
        with (
            patch("simbox.vm.subprocess.run", return_value=_completed("started\n")),
            patch.object(mgr, "_wait_and_pin_vm", side_effect=QmpError("qmp offline")),
            pytest.raises(
                VmError, match="VM 'macos26' started, but vCPU pinning failed: qmp offline"
            ),
        ):
            mgr.start_vm("macos26", headless=True, pin=True)

        with (
            patch.object(mgr, "qmp_session", side_effect=QmpError("no socket")),
            patch("simbox.vm.resolve_live_vm_pid", return_value=None),
            patch.object(mgr, "start_vm", return_value="started\n"),
            patch.object(mgr, "_wait_and_pin_vm", side_effect=VmError("affinity denied")),
            pytest.raises(
                VmError, match="VM 'macos26' started, but vCPU pinning failed: affinity denied"
            ),
        ):
            mgr.wake_vm("macos26", pin=True)

        # 7. Huge ints (10**5000) on cpus / memory_gb raise VmError without ValueError
        for huge in (10**5000, 1025):
            with pytest.raises(VmError, match="cpus must be an integer between 1 and"):
                mgr.set_vm_options("macos26", cpus=huge)
            with pytest.raises(VmError, match="cpus must be an integer between 1 and"):
                build_create_argv(
                    Path("/bin/reims-ctl"), "macos26", get_profile("macos26-x64"), cpus=huge
                )
        for huge_mem in (10**5000, 4097):
            with pytest.raises(VmError, match="memory_gb must be an integer between 1 and"):
                mgr.set_vm_options("macos26", memory_gb=huge_mem)
            with pytest.raises(VmError, match="memory_gb must be an integer between 1 and"):
                build_create_argv(
                    Path("/bin/reims-ctl"),
                    "macos26",
                    get_profile("macos26-x64"),
                    memory_gb=huge_mem,
                )

    def test_wake_vm_refreshes_qmp_timeout_per_rpc_against_deadline(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims"))
        mgr = VmManager(paths)

        clock = {"now": 100.0}

        def fake_monotonic() -> float:
            return clock["now"]

        recorded_timeouts: list[tuple[str, float]] = []

        class FakeQmp:
            def __init__(self, timeout: float) -> None:
                self.timeout = timeout
                self._status_calls = 0

            def __enter__(self) -> FakeQmp:
                clock["now"] += 1.0  # connect/handshake took 1.0s
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def query_status(self) -> dict[str, object]:
                self._status_calls += 1
                recorded_timeouts.append((f"query_status_{self._status_calls}", self.timeout))
                clock["now"] += 1.5
                if self._status_calls == 1:
                    return {"running": False, "status": "paused"}
                return {"running": True, "status": "running"}

            def resume(self) -> None:
                recorded_timeouts.append(("resume", self.timeout))
                clock["now"] += 1.25

        with (
            patch("simbox.vm.time.monotonic", side_effect=fake_monotonic),
            patch.object(
                mgr, "qmp_session", side_effect=lambda _name, *, timeout=10.0: FakeQmp(timeout)
            ),
        ):
            res = mgr.wake_vm("macos26", timeout=5.0)

        assert res.action == "resumed"
        assert [name for name, _ in recorded_timeouts] == [
            "query_status_1",
            "resume",
            "query_status_2",
        ]
        t1, t2, t3 = (val for _, val in recorded_timeouts)
        assert t1 == pytest.approx(4.0)
        assert t2 == pytest.approx(2.5)
        assert t3 == pytest.approx(1.25)
        assert t1 > t2 > t3 > 0.0

        # Expired budget before resume() raises VmError without calling resume()
        clock["now"] = 200.0
        resume_called = False

        class SlowStatusQmp:
            def __init__(self, timeout: float) -> None:
                self.timeout = timeout

            def __enter__(self) -> SlowStatusQmp:
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def query_status(self) -> dict[str, object]:
                clock["now"] += 3.0  # exceeds 2.0s budget
                return {"running": False, "status": "paused"}

            def resume(self) -> None:
                nonlocal resume_called
                resume_called = True

        with (
            patch("simbox.vm.time.monotonic", side_effect=fake_monotonic),
            patch.object(
                mgr,
                "qmp_session",
                side_effect=lambda _name, *, timeout=10.0: SlowStatusQmp(timeout),
            ),
            pytest.raises(VmError, match="Timed out during QMP resume"),
        ):
            mgr.wake_vm("macos26", timeout=2.0)
        assert resume_called is False

    def test_start_vm_lifecycle_lock_network_disabled_ssh_and_wake_post_resume_verify(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.optimize import vm_lifecycle_lock
        from simbox.vm import VmTomlSshResolution

        paths = SimboxPaths(home=tmp_path / "simbox")
        _install_fake_engine(paths)
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims"))
        mgr = VmManager(paths)
        vm_dir = mgr.vm_dir("macos26")
        vm_dir.mkdir(parents=True)

        # 1. start_vm refuses to start while vm_lifecycle_lock is held (e.g., by --defrag)
        with (
            vm_lifecycle_lock(vm_dir, action="defragment VM 'macos26'"),
            patch("simbox.vm.subprocess.run") as mock_sub,
            pytest.raises(VmError, match="Cannot start VM 'macos26': another VM lifecycle"),
        ):
            mgr.start_vm("macos26", headless=True)
        mock_sub.assert_not_called()

        # Once released, start_vm succeeds cleanly; non-existent vm_dir also degrades cleanly
        with patch("simbox.vm.subprocess.run", return_value=_completed("started\n")):
            assert mgr.start_vm("macos26", headless=True) == "started\n"
            assert mgr.start_vm("not-created-yet", headless=True) == "started\n"
        assert not mgr.vm_dir("not-created-yet").exists()

        # 2. _resolve_vm_toml_ssh_port distinguishes network.enabled = false, true, and malformed
        register_vm(
            paths,
            VmRecord(
                name="macos26",
                profile="macos26-x64",
                arch="x86_64",
                ssh_port=2222,
            ),
        )
        (vm_dir / "vm.toml").write_text(
            "[network]\nenabled = false\nssh_port = 2299\n",
            encoding="utf-8",
        )
        assert mgr._resolve_vm_toml_ssh_port("macos26") == VmTomlSshResolution(
            port=None, network_disabled=True
        )
        assert mgr._resolve_vm_ssh_port("macos26", check_state=False) is None
        # Registered VM with network.enabled = false MUST also return None (preventing
        # closing another VM's SSH ControlMaster on a shared port!).
        assert mgr._resolve_vm_ssh_port("macos26", check_state=True) is None

        # Malformed non-bool network.enabled ("false", 0) returns port=None, network_disabled=False
        for bad_enabled in ('"false"', "0"):
            (vm_dir / "vm.toml").write_text(
                f"[network]\nenabled = {bad_enabled}\nssh_port = 2299\n",
                encoding="utf-8",
            )
            assert mgr._resolve_vm_toml_ssh_port("macos26") == VmTomlSshResolution(
                port=None, network_disabled=False
            )
            assert mgr._resolve_vm_ssh_port("macos26", check_state=False) is None
            assert mgr._resolve_vm_ssh_port("macos26", check_state=True) == 2222

        (vm_dir / "vm.toml").write_text(
            "[network]\nenabled = true\nssh_port = 2299\n",
            encoding="utf-8",
        )
        assert mgr._resolve_vm_toml_ssh_port("macos26") == VmTomlSshResolution(
            port=2299, network_disabled=False
        )
        assert mgr._resolve_vm_ssh_port("macos26", check_state=False) == 2299
        assert mgr._resolve_vm_ssh_port("macos26", check_state=True) == 2222

        # 2b. ~nonexistent_user in vms.toml translates RuntimeError -> VmError/QmpError,
        #     and trailing spaces in vms.toml dir are preserved verbatim (not stripped).
        from simbox.errors import QmpError
        from simbox.qmp import discover_qmp_socket

        reims_cfg = tmp_path / "reims_cfg"
        reims_cfg.mkdir(parents=True)
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", str(reims_cfg))
        spaced_dir = tmp_path / "spaced_vm "
        (reims_cfg / "vms.toml").write_text(
            '[[vm]]\nname = "ghost"\ndir = "~simbox_nonexistent_user_999999/vm"\n'
            f'[[vm]]\nname = "spaced"\ndir = "{spaced_dir}"\n',
            encoding="utf-8",
        )
        with pytest.raises(VmError, match="Failed to resolve VM directory for 'ghost'"):
            mgr.vm_dir("ghost")
        with pytest.raises(QmpError, match="Failed to resolve VM directory for 'ghost'"):
            discover_qmp_socket("ghost")
        assert mgr.vm_dir("spaced") == spaced_dir

        # 3. wake_vm fails with VmError (no start_vm, no pin) if post-resume running != True
        for post_state in ("io-error", "shutdown", "paused"):
            fail_qmp = MagicMock()
            fail_qmp.__enter__.return_value = fail_qmp
            fail_qmp.query_status.side_effect = [
                {"running": False, "status": "paused"},
                {"running": False, "status": post_state},
            ]
            with (
                patch.object(mgr, "qmp_session", return_value=fail_qmp),
                patch.object(mgr, "start_vm") as mock_start,
                patch("simbox.vm.pin_vm_threads") as mock_pin,
                pytest.raises(
                    VmError,
                    match=(
                        r"did not enter running state after QMP resume "
                        rf"\(status='{post_state}', running=False\)"
                    ),
                ),
            ):
                mgr.wake_vm("macos26", pin=True)
            fail_qmp.resume.assert_called_once()
            mock_start.assert_not_called()
            mock_pin.assert_not_called()

    def test_start_vm_subtracts_setup_elapsed_time_from_run_cmd_timeout(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        _install_fake_engine(paths)
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "reims"))
        mgr = VmManager(paths)
        vm_dir = mgr.vm_dir("macos26")
        vm_dir.mkdir(parents=True)

        # 1. Partial budget spent during vm_dir/lock setup reduces timeout passed to _run_cmd
        clock = iter([100.0, 103.5])
        with (
            patch("simbox.vm.time.monotonic", side_effect=lambda: next(clock)),
            patch.object(mgr, "_run_cmd", return_value=_completed("started\n")) as mock_run,
        ):
            assert mgr.start_vm("macos26", headless=True, timeout=10.0) == "started\n"
        mock_run.assert_called_once()
        assert mock_run.call_args.kwargs["timeout"] == pytest.approx(6.5)

        # 2. Expired budget before _run_cmd raises VmError without launching reims-ctl
        expired_clock = iter([200.0, 210.5])
        with (
            patch("simbox.vm.time.monotonic", side_effect=lambda: next(expired_clock)),
            patch.object(mgr, "_run_cmd") as mock_run_expired,
            pytest.raises(VmError, match=r"Starting VM 'macos26' timed out after 10s"),
        ):
            mgr.start_vm("macos26", headless=True, timeout=10.0)
        mock_run_expired.assert_not_called()

    def test_invalid_reims_dir_overrides_raise_structured_errors_and_toml_recursion_parity(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.errors import QmpError
        from simbox.qmp import discover_qmp_socket

        paths = SimboxPaths(home=tmp_path / "simbox_bad_reims")
        _install_fake_engine(paths)
        mgr = VmManager(paths)

        # 1. Invalid REIMS_CTL_DATA_DIR translates ValueError -> VmError / QmpError
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", "~simbox_nonexistent_user_999999/data")
        with pytest.raises(VmError, match="Failed to resolve reims-ctl data directory"):
            mgr.create_vm("macos26", "macos26-x64")
        with (
            pytest.raises(QmpError, match="Failed to resolve reims-ctl directories"),
            mgr.qmp_session("macos26"),
        ):
            pass

        # 2. Invalid REIMS_CTL_CONFIG_DIR translates ValueError -> QmpError in _open_qmp_session
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(tmp_path / "valid_data"))
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", "~simbox_nonexistent_user_999999/cfg")
        with (
            pytest.raises(QmpError, match="Failed to resolve reims-ctl directories"),
            mgr.qmp_session("macos26"),
        ):
            pass

        # 3. Direct discover_qmp_socket with unexpandable vm_dir raises QmpError
        with pytest.raises(QmpError, match="Failed to resolve VM directory"):
            discover_qmp_socket("macos26", vm_dir=Path("~simbox_nonexistent_user_999999/vm"))

        # 4. Deeply nested vm.toml triggering RecursionError returns port=None cleanly
        valid_cfg = tmp_path / "valid_cfg_rec"
        valid_cfg.mkdir()
        nested_vm = tmp_path / "valid_data" / "vms" / "nested"
        nested_vm.mkdir(parents=True)
        (nested_vm / "vm.toml").write_text(
            "a = " + ("[" * 2000) + ("]" * 2000) + "\n", encoding="utf-8"
        )
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", str(valid_cfg))
        res = mgr._resolve_vm_toml_ssh_port("nested")
        assert res.port is None
        assert res.network_disabled is False


class TestWave6VmRegistryEnrichmentAndAdopt:
    def test_vm_record_ssh_identity_validation_and_roundtrip(self) -> None:
        rec = VmRecord(
            name="macos27",
            profile="macos27-arm64",
            arch="arm64",
            ssh_port=2222,
            ssh_identity="~/.ssh/simbox_ed25519",
        )
        data = rec.to_dict()
        assert data["ssh_identity"] == "~/.ssh/simbox_ed25519"
        assert VmRecord.from_dict(data) == rec

        # Legacy v1 state dict without ssh_identity still deserializes cleanly.
        legacy = {
            "name": "macos26",
            "profile": "macos26-x64",
            "arch": "x86_64",
            "ssh_port": 2223,
        }
        rec_legacy = VmRecord.from_dict(legacy)
        assert rec_legacy.ssh_identity is None
        assert "ssh_identity" not in rec_legacy.to_dict()

        for bad_id in ("", "   ", "-oProxyCommand=id", 'a"b', "a%b", "${HOME}/k", "a\nb"):
            with pytest.raises(VmError, match="ssh_identity"):
                VmRecord(
                    name="macos27",
                    profile="macos27-arm64",
                    arch="arm64",
                    ssh_port=2222,
                    ssh_identity=bad_id,
                )

    def test_list_vms_enriches_reims_only_from_vm_toml_and_register_existing_vm(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        _install_fake_engine(paths)
        reims_data = tmp_path / "reims_data"
        reims_cfg = tmp_path / "reims_cfg"
        reims_cfg.mkdir()
        vm_dir = reims_data / "vms" / "macos27"
        vm_dir.mkdir(parents=True)
        (vm_dir / "vm.toml").write_text(
            'name = "macos27"\n'
            'profile = "vmapple-arm64"\n'
            "cpus = 4\n"
            "memory_mib = 8192\n"
            "\n"
            "[network]\n"
            "enabled = true\n"
            "ssh_port = 2222\n"
            "\n"
            "[[network.forwards]]\n"
            'protocol = "tcp"\n'
            'bind = "loopback"\n'
            "host_port = 8081\n"
            "guest_port = 8081\n",
            encoding="utf-8",
        )
        # Also test a VM with networking disabled -> ssh_port must stay None.
        net_off_dir = reims_data / "vms" / "offlinevm"
        net_off_dir.mkdir(parents=True)
        (net_off_dir / "vm.toml").write_text(
            'name = "offlinevm"\nprofile = "q35-x86_64"\n'
            "[network]\nenabled = false\nssh_port = 2299\n",
            encoding="utf-8",
        )
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", str(reims_cfg))

        mgr = VmManager(paths)
        reims_json = json.dumps(
            [
                {"name": "macos27", "dir": str(vm_dir), "state": "stopped", "pid": None},
                {"name": "offlinevm", "dir": str(net_off_dir), "state": "stopped", "pid": None},
            ]
        )
        with patch("simbox.vm.subprocess.run", return_value=_completed(reims_json)):
            vms = mgr.list_vms()
        by_name = {v["name"]: v for v in vms}
        assert by_name["macos27"]["registered"] is False
        assert by_name["macos27"]["profile"] == "vmapple-arm64"
        assert by_name["macos27"]["arch"] == "arm64"
        assert by_name["macos27"]["ssh_port"] == 2222
        assert by_name["macos27"]["forwards"] == ["tcp:127.0.0.1:8081-:8081"]
        assert by_name["offlinevm"]["arch"] == "x86_64"
        assert by_name["offlinevm"]["ssh_port"] is None

        # Adopt macos27 into state.json via register_existing_vm
        rec = mgr.register_existing_vm("macos27", ssh_identity="~/.ssh/simbox_ed25519")
        assert rec.profile == "macos27-arm64"
        assert rec.arch == "arm64"
        assert rec.ssh_port == 2222
        assert rec.ssh_user == "simbox"
        assert rec.ssh_identity == "~/.ssh/simbox_ed25519"
        assert rec.forwards == ("tcp:127.0.0.1:8081-:8081",)
        assert get_vm_record(paths, "macos27") == rec

        # Re-registering preserves created_at and existing ssh_identity when omitted.
        rec2 = mgr.register_existing_vm("macos27", notes="verified")
        assert rec2.created_at == rec.created_at
        assert rec2.ssh_identity == "~/.ssh/simbox_ed25519"
        assert rec2.notes == "verified"

    def test_list_vms_malformed_dir_network_disabled_and_relative_ssh_identity_anchoring(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        _install_fake_engine(paths)
        reims_data = tmp_path / "reims_data"
        reims_cfg = tmp_path / "reims_cfg"
        reims_cfg.mkdir()
        off_dir = reims_data / "vms" / "netoff"
        off_dir.mkdir(parents=True)
        (off_dir / "vm.toml").write_text(
            'name = "netoff"\nprofile = "q35-x86_64"\n'
            "[network]\nenabled = false\nssh_port = 2299\n",
            encoding="utf-8",
        )
        ok_dir = reims_data / "vms" / "okvm"
        ok_dir.mkdir(parents=True)
        (ok_dir / "vm.toml").write_text(
            'name = "okvm"\nprofile = "vmapple-arm64"\n'
            "[network]\nenabled = true\nssh_port = 2244\n",
            encoding="utf-8",
        )
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", str(reims_cfg))
        monkeypatch.chdir(tmp_path)

        mgr = VmManager(paths)
        # Non-string dir (123) must not crash, and network.enabled=false must clear entry.ssh_port.
        reims_json = json.dumps(
            [
                {"name": "baddir", "dir": 123, "state": "stopped", "pid": None},
                {
                    "name": "netoff",
                    "dir": str(off_dir),
                    "state": "stopped",
                    "pid": None,
                    "ssh_port": 2299,
                },
            ]
        )
        with patch("simbox.vm.subprocess.run", return_value=_completed(reims_json)):
            vms = mgr.list_vms()
        by_name = {v["name"]: v for v in vms}
        assert by_name["baddir"]["dir"] == "123"
        assert by_name["netoff"]["ssh_port"] is None

        # Relative non-~ ssh_identity is anchored to CWD as an absolute path on persistence.
        rec = mgr.register_existing_vm("okvm", ssh_identity="keys/simbox_ed25519")
        assert rec.ssh_identity == str((tmp_path / "keys" / "simbox_ed25519").absolute())
        assert Path(rec.ssh_identity).is_absolute()
        assert get_vm_record(paths, "okvm") == rec

        # And VmManager._state_lock is acquired during register_existing_vm.
        import contextlib

        import simbox.vm as vm_mod

        lock_entered = False
        orig_lock = vm_mod._state_lock

        @contextlib.contextmanager
        def _spy_lock(p: SimboxPaths):
            nonlocal lock_entered
            lock_entered = True
            with orig_lock(p):
                yield

        with patch("simbox.vm._state_lock", side_effect=_spy_lock):
            mgr.register_existing_vm("okvm", notes="locked")
        assert lock_entered is True

        # Re-registering an existing macos27-x64-hybrid VM without --profile must preserve
        # its profile instead of overwriting it with macos26-x64 (both map to q35-x86_64).
        hybrid_dir = reims_data / "vms" / "hybrid27"
        hybrid_dir.mkdir(parents=True)
        (hybrid_dir / "vm.toml").write_text(
            'name = "hybrid27"\nprofile = "q35-x86_64"\n'
            "[network]\nenabled = true\nssh_port = 2224\n",
            encoding="utf-8",
        )
        reg_hybrid = mgr.register_existing_vm("hybrid27", profile_name="macos27-x64-hybrid")
        assert reg_hybrid.profile == "macos27-x64-hybrid"
        updated_hybrid = mgr.register_existing_vm(
            "hybrid27", ssh_identity="~/.ssh/simbox_ed25519", notes="keep-hybrid"
        )
        assert updated_hybrid.profile == "macos27-x64-hybrid"
        assert updated_hybrid.arch == "x86_64"
        assert updated_hybrid.ssh_identity == "~/.ssh/simbox_ed25519"
        assert updated_hybrid.notes == "keep-hybrid"

        # Stored ssh_port is preserved on unrelated updates even when vm.toml has another port;
        # explicit ssh_port still overrides it.
        custom_port_rec = mgr.register_existing_vm("hybrid27", ssh_port=2255)
        assert custom_port_rec.ssh_port == 2255
        notes_only_rec = mgr.register_existing_vm("hybrid27", notes="keep-port")
        assert notes_only_rec.ssh_port == 2255

        # Explicit empty network.forwards = [] clears stale forwards in state.json, whereas
        # missing forwards metadata preserves existing forwards.
        (hybrid_dir / "vm.toml").write_text(
            'name = "hybrid27"\nprofile = "q35-x86_64"\n'
            "[network]\nenabled = true\nssh_port = 2224\n"
            '[[network.forwards]]\nprotocol = "tcp"\nbind = "loopback"\n'
            "host_port = 8081\nguest_port = 8081\n",
            encoding="utf-8",
        )
        with_fwd = mgr.register_existing_vm("hybrid27")
        assert with_fwd.forwards == ("tcp:127.0.0.1:8081-:8081",)

        # Removing [network.forwards] key -> metadata absent -> preserves existing forwards.
        (hybrid_dir / "vm.toml").write_text(
            'name = "hybrid27"\nprofile = "q35-x86_64"\n'
            "[network]\nenabled = true\nssh_port = 2224\n",
            encoding="utf-8",
        )
        preserved_fwd = mgr.register_existing_vm("hybrid27", notes="missing-fwds-key")
        assert preserved_fwd.forwards == ("tcp:127.0.0.1:8081-:8081",)

        # Setting explicit forwards = [] -> clears stored forwards!
        (hybrid_dir / "vm.toml").write_text(
            'name = "hybrid27"\nprofile = "q35-x86_64"\n'
            "[network]\nenabled = true\nssh_port = 2224\nforwards = []\n",
            encoding="utf-8",
        )
        cleared_fwd = mgr.register_existing_vm("hybrid27", notes="empty-fwds")
        assert cleared_fwd.forwards == ()


class TestMacDisplayPresetAndStandbyWakeBenchmark:
    def test_build_create_argv_accepts_mac_display_preset(self) -> None:
        profile = get_profile("macos26-x64")
        argv = build_create_argv(
            Path("/usr/bin/reims-ctl"),
            "studio26",
            profile,
            resolution="macbook-pro-14",
        )
        res_idx = argv.index("--resolution")
        assert argv[res_idx + 1] == "1512x982"

    def test_standby_wake_benchmark_samples_zero_cpu_and_wake(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.vm import VmWakeResult

        paths = SimboxPaths(tmp_path / "simbox")
        mgr = VmManager(paths)
        vm_dir = tmp_path / "vms" / "mac26"
        vm_dir.mkdir(parents=True)
        (vm_dir / "qemu.pid").write_text("4242\n", encoding="utf-8")

        proc_root = tmp_path / "proc"
        pid_dir = proc_root / "4242"
        pid_dir.mkdir(parents=True)
        (pid_dir / "stat").write_text(
            "4242 (qemu-system-x86) S 1 1 1 0 -1 0 0 0 0 0 1200 300 0 0 20 0 4 0 0 0 0\n",
            encoding="utf-8",
        )
        (pid_dir / "status").write_text("Name:\tqemu\nVmRSS:\t2048000 kB\n", encoding="utf-8")
        (pid_dir / "cmdline").write_bytes(
            f"/usr/bin/qemu-system-x86_64\x00-pidfile\x00{vm_dir / 'qemu.pid'}\x00".encode()
        )

        monkeypatch.setattr(mgr, "vm_dir", lambda _n: vm_dir)
        status_seq = iter(
            [
                {"status": "running", "running": True},
                {"status": "paused", "running": False},
            ]
        )
        monkeypatch.setattr(mgr, "query_vm_status_qmp", lambda _n: next(status_seq))
        monkeypatch.setattr(
            mgr,
            "standby_vm",
            lambda _n, **_kw: {
                "vm_name": "mac26",
                "status": "paused",
                "running": False,
                "elapsed_ms": 4.2,
                "rss_mib": 2000.0,
            },
        )
        monkeypatch.setattr(
            mgr,
            "wake_vm",
            lambda _n, **_kw: VmWakeResult(
                vm_name="mac26",
                action="resumed",
                status={"running": True, "status": "running"},
                elapsed_ms=11.5,
                ssh_ready_ms=None,
                pinned=True,
                pin_result=None,
            ),
        )

        res = mgr.standby_wake_benchmark(
            "mac26",
            settle_seconds=0.01,
            proc_root=proc_root,
        )
        assert res.standby_ms == pytest.approx(4.2)
        assert res.standby_cpu_pct == pytest.approx(0.0)
        assert res.standby_rss_mib == pytest.approx(2000.0)
        assert res.wake_action == "resumed"
        assert res.wake_ms == pytest.approx(11.5)
        assert res.pinned is True

    def test_standby_vm_rss_and_benchmark_interrupt_recovery(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(tmp_path / "simbox")
        mgr = VmManager(paths)
        vm_dir = tmp_path / "vms" / "mac26"
        vm_dir.mkdir(parents=True)
        (vm_dir / "qemu.pid").write_text("4242\n", encoding="utf-8")

        proc_root = tmp_path / "proc"
        pid_dir = proc_root / "4242"
        pid_dir.mkdir(parents=True)
        (pid_dir / "stat").write_text(
            "4242 (qemu-system-x86) S 1 1 1 0 -1 0 0 0 0 0 100 50 0 0 20 0 4 0 0 0 0\n",
            encoding="utf-8",
        )
        (pid_dir / "status").write_text("Name:\tqemu\nVmRSS:\t1024000 kB\n", encoding="utf-8")
        (pid_dir / "cmdline").write_bytes(
            f"/usr/bin/qemu-system-x86_64\x00-pidfile\x00{vm_dir / 'qemu.pid'}\x00".encode()
        )
        monkeypatch.setattr(mgr, "vm_dir", lambda _n: vm_dir)
        monkeypatch.setattr(
            mgr,
            "pause_vm_qmp",
            lambda _n: {"status": "paused", "running": False},
        )

        sb = mgr.standby_vm("mac26", proc_root=proc_root)
        assert sb["running"] is False
        assert sb["rss_mib"] == pytest.approx(1000.0)

        # KeyboardInterrupt during settle must trigger best-effort resume_vm_qmp
        resumed_calls: list[str] = []
        monkeypatch.setattr(
            mgr,
            "query_vm_status_qmp",
            lambda _n: {"status": "running", "running": True},
        )
        monkeypatch.setattr(
            mgr,
            "resume_vm_qmp",
            lambda n: resumed_calls.append(n) or {"status": "running", "running": True},
        )

        def boom_sleep(_s: float) -> None:
            raise KeyboardInterrupt()

        monkeypatch.setattr("simbox.vm.time.sleep", boom_sleep)
        with pytest.raises(KeyboardInterrupt):
            mgr.standby_wake_benchmark("mac26", settle_seconds=1.0, proc_root=proc_root)
        assert resumed_calls == ["mac26"]

        # Non-paused standby_vm state is rejected cleanly
        monkeypatch.setattr(
            mgr,
            "pause_vm_qmp",
            lambda _n: {"status": "running", "running": True},
        )
        with pytest.raises(VmError, match="did not enter paused standby"):
            mgr.standby_wake_benchmark("mac26", settle_seconds=0.0, proc_root=proc_root)

        # Already-paused guest is rejected upfront without calling standby_vm or resume_vm_qmp
        resumed_calls.clear()
        standby_called = False

        def fail_if_standby(_n: str, **_kw: object) -> dict[str, object]:
            nonlocal standby_called
            standby_called = True
            return {"status": "paused", "running": False, "elapsed_ms": 1.0}

        monkeypatch.setattr(
            mgr, "query_vm_status_qmp", lambda _n: {"status": "paused", "running": False}
        )
        monkeypatch.setattr(mgr, "standby_vm", fail_if_standby)
        with pytest.raises(VmError, match="not actively running"):
            mgr.standby_wake_benchmark("mac26", settle_seconds=0.0, proc_root=proc_root)
        assert standby_called is False
        assert resumed_calls == []

        # Failure inside standby_vm (e.g. post-stop timeout/interrupt) triggers best-effort resume
        resumed_calls.clear()
        monkeypatch.setattr(
            mgr, "query_vm_status_qmp", lambda _n: {"status": "running", "running": True}
        )
        monkeypatch.setattr(
            mgr,
            "standby_vm",
            lambda _n, **_kw: (_ for _ in ()).throw(VmError("post-stop status timeout")),
        )
        with pytest.raises(VmError, match="post-stop status timeout"):
            mgr.standby_wake_benchmark("mac26", settle_seconds=0.0, proc_root=proc_root)
        assert resumed_calls == ["mac26"]

        # Guest resumed externally during settle window is rejected (no running CPU reported)
        resumed_calls.clear()
        monkeypatch.setattr("simbox.vm.time.sleep", lambda _s: None)
        ext_seq = iter(
            [
                {"status": "running", "running": True},
                {"status": "running", "running": True},
            ]
        )
        monkeypatch.setattr(mgr, "query_vm_status_qmp", lambda _n: next(ext_seq))
        monkeypatch.setattr(
            mgr,
            "standby_vm",
            lambda _n, **_kw: {"status": "paused", "running": False, "elapsed_ms": 2.0},
        )
        with pytest.raises(VmError, match="did not remain paused"):
            mgr.standby_wake_benchmark("mac26", settle_seconds=0.01, proc_root=proc_root)
        assert resumed_calls == []

        # wake_vm(allow_start=False) must NOT start a replacement VM if QEMU exited
        from simbox.errors import QmpError

        start_called = False

        def fail_if_started(*_a: object, **_kw: object) -> None:
            nonlocal start_called
            start_called = True

        monkeypatch.setattr(
            mgr,
            "qmp_session",
            lambda *_a, **_kw: (_ for _ in ()).throw(QmpError("qmp gone")),
        )
        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda *_a, **_kw: None)
        monkeypatch.setattr(mgr, "start_vm", fail_if_started)
        with pytest.raises(QmpError, match="qmp gone"):
            mgr.wake_vm("mac26", allow_start=False)
        assert start_called is False
