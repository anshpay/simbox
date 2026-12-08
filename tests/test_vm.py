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
