from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from simbox import __version__
from simbox.benchmark import BenchmarkReport, GpuTelemetry
from simbox.cli import main
from simbox.doctor import CheckResult, DoctorReport, HostInfo, Severity
from simbox.drivers import DriverArtifact, DriverBundleManifest
from simbox.engine import EngineStatus, LibCheckResult
from simbox.iphone import GuestEnvironmentInfo, SimulatorDevice
from simbox.macos27 import EacsMonitorResult
from simbox.smoke import SmokeTestResult
from simbox.vm import EacsResult, VmRecord


def _sample_report(*, ok: bool) -> DoctorReport:
    host = HostInfo(
        kernel_release="7.2.15-4-omarchy",
        kernel_version=(7, 2, 15),
        arch="x86_64",
        cpu_count=12,
        ram_total_gib=15.0,
        swap_total_gib=30.0,
        disk_free_gib=250.0,
        disk_fstype="btrfs",
        gpus=(),
    )
    checks = (
        CheckResult(
            "kernel",
            Severity.OK if ok else Severity.FAIL,
            "Linux 7.2.15" if ok else "Linux 6.8.0 too old",
        ),
    )
    return DoctorReport(host=host, checks=checks)


class TestCliCommands:
    def test_version_command(self, capsys: pytest.CaptureFixture[str]) -> None:
        rc = main(["version"])
        assert rc == 0
        assert capsys.readouterr().out.strip() == f"simbox {__version__}"

    def test_doctor_exit_codes_and_json(self, capsys: pytest.CaptureFixture[str]) -> None:
        with patch("simbox.cli.run_doctor", return_value=_sample_report(ok=True)):
            assert main(["doctor"]) == 0
            assert "ALL CHECKS PASSED" in capsys.readouterr().out

        with patch("simbox.cli.run_doctor", return_value=_sample_report(ok=False)):
            assert main(["doctor", "--json"]) == 1
            payload = json.loads(capsys.readouterr().out)
            assert payload["ok"] is False

    def test_profiles_list_and_show(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert main(["profiles", "list", "--json"]) == 0
        items = json.loads(capsys.readouterr().out)
        assert [item["name"] for item in items] == [
            "macos27-arm64",
            "macos26-x64",
            "macos27-x64-hybrid",
        ]

        assert main(["profiles", "show", "macos27-arm64", "--json"]) == 0
        profile = json.loads(capsys.readouterr().out)
        assert profile["ssh_port"] == 2222
        assert profile["arch"] == "arm64"

        assert main(["profiles", "show", "does-not-exist"]) == 1
        err = capsys.readouterr().err
        assert "Unknown VM profile" in err

        assert main(["profiles", "show", "does-not-exist", "--json"]) == 1
        err_json = json.loads(capsys.readouterr().out)
        assert err_json["ok"] is False
        assert err_json["type"] == "ProfileError"

    def test_engine_status_and_check_libs_exit_codes(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        fake_status = EngineStatus(
            installed=False,
            version=None,
            tag=None,
            source=None,
            engine_root=None,
            reims_ctl=None,
            qemu_x86_64=None,
            qemu_aarch64=None,
            tools={"reims-vgpu-compile": None, "reims-restore": None, "reims-util": None},
            manifest_path=None,
        )
        with patch("simbox.cli.get_engine_status", return_value=fake_status):
            assert main(["engine", "status", "--json"]) == 0
            data = json.loads(capsys.readouterr().out)
            assert data["installed"] is False

        clean_libs = [
            LibCheckResult("reims-ctl", Path("/bin/reims-ctl"), present=True, missing_libs=()),
            LibCheckResult(
                "qemu-system-x86_64",
                Path("/bin/qemu-system-x86_64"),
                present=True,
                missing_libs=(),
            ),
            LibCheckResult("qemu-system-aarch64", None, present=False),
        ]
        with patch("simbox.cli.check_engine_libs", return_value=clean_libs):
            assert main(["engine", "check-libs", "--json"]) == 0
            data = json.loads(capsys.readouterr().out)
            assert data["ok"] is True

        no_qemu_libs = [
            LibCheckResult("reims-ctl", Path("/bin/reims-ctl"), present=True, missing_libs=()),
            LibCheckResult("qemu-system-x86_64", None, present=False),
            LibCheckResult("qemu-system-aarch64", None, present=False),
        ]
        with patch("simbox.cli.check_engine_libs", return_value=no_qemu_libs):
            assert main(["engine", "check-libs", "--json"]) == 1
            data = json.loads(capsys.readouterr().out)
            assert data["ok"] is False

        with patch("simbox.cli.check_engine_libs", return_value=no_qemu_libs):
            assert main(["engine", "check-libs"]) == 1
            assert "no QEMU binary installed" in capsys.readouterr().out

        broken_libs = [
            LibCheckResult(
                "reims-ctl",
                Path("/bin/reims-ctl"),
                present=True,
                missing_libs=("libslirp.so.0",),
            ),
            LibCheckResult(
                "qemu-system-x86_64",
                Path("/bin/qemu-system-x86_64"),
                present=True,
                missing_libs=(),
            ),
        ]
        with patch("simbox.cli.check_engine_libs", return_value=broken_libs):
            assert main(["engine", "check-libs"]) == 1
            assert "libslirp.so.0" in capsys.readouterr().out

    def test_engine_install_routes_prebuilt_and_source(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        fake_status = EngineStatus(
            installed=True,
            version="1.0.0",
            tag="v1.0.0",
            source="prebuilt",
            engine_root=Path("/tmp/engine"),
            reims_ctl=Path("/tmp/engine/bin/reims-ctl"),
            qemu_x86_64=None,
            qemu_aarch64=None,
            tools={},
            manifest_path=None,
        )
        with patch("simbox.cli.install_prebuilt_engine", return_value=fake_status) as mock_pre:
            assert (
                main(
                    [
                        "engine",
                        "install",
                        "--tag",
                        "v1.0.0",
                        "--force",
                        "--prerelease",
                        "--json",
                    ]
                )
                == 0
            )
            mock_pre.assert_called_once()
            _, kwargs = mock_pre.call_args
            assert kwargs == {"tag": "v1.0.0", "force": True, "include_prerelease": True}
            assert json.loads(capsys.readouterr().out)["version"] == "1.0.0"

        with patch("simbox.cli.install_engine_from_source", return_value=fake_status) as mock_src:
            assert main(["engine", "install", "--from-source", "--ref", "main"]) == 0
            mock_src.assert_called_once()
            _, kwargs = mock_src.call_args
            assert kwargs == {"ref": "main"}

        with patch("simbox.cli.install_engine_from_source", return_value=fake_status) as mock_src:
            assert main(["engine", "install", "--from-source"]) == 0
            mock_src.assert_called_once()
            _, kwargs = mock_src.call_args
            assert kwargs == {"ref": "master"}

    @pytest.mark.parametrize(
        "argv",
        [
            ["engine", "install", "--ref", "main", "--json"],
            ["engine", "install", "--disable-spice", "--json"],
            ["engine", "install", "--from-source", "--tag", "v1.0.0", "--json"],
            ["engine", "install", "--from-source", "--force", "--json"],
            ["engine", "install", "--from-source", "--prerelease", "--json"],
        ],
    )
    def test_engine_install_rejects_conflicting_flags(
        self, argv: list[str], capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert main(argv) == 1
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is False
        assert payload["type"] == "SimboxError"

    def test_oserror_formatted_as_json_error(self, capsys: pytest.CaptureFixture[str]) -> None:
        with patch("simbox.cli.install_prebuilt_engine", side_effect=PermissionError("denied")):
            assert main(["engine", "install", "--json"]) == 1
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is False
        assert payload["type"] == "PermissionError"
        assert "denied" in payload["error"]


class TestVmAndSnapshotCliCommands:
    def test_vm_list_create_pause_unpause_screendump(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        sample_vms = [
            {
                "name": "ios27",
                "state": "paused",
                "running": False,
                "dir": "/vms/ios27",
                "present_in_reims": True,
                "registered": True,
                "profile": "macos27-arm64",
                "arch": "arm64",
                "ssh_port": 2222,
            },
            {
                "name": "orphaned",
                "state": "missing",
                "running": False,
                "dir": None,
                "present_in_reims": False,
                "registered": True,
                "profile": "macos26-x64",
                "arch": "x86_64",
                "ssh_port": 2223,
            },
        ]
        with patch("simbox.cli.VmManager.list_vms", return_value=sample_vms):
            assert main(["vm", "list", "--json"]) == 0
            assert json.loads(capsys.readouterr().out)[0]["state"] == "paused"
            assert main(["vm", "list"]) == 0
            table = capsys.readouterr().out
            assert "macos27-arm64" in table
            assert "paused" in table
            assert "simbox-only" in table

        rec = VmRecord(
            name="ios27",
            profile="macos27-arm64",
            arch="arm64",
            ssh_port=2222,
            created_at="2026-12-08T00:00:00+00:00",
        )
        with patch("simbox.cli.VmManager.create_vm", return_value=rec) as mock_create:
            assert (
                main(
                    [
                        "vm",
                        "create",
                        "ios27",
                        "--profile",
                        "macos27-arm64",
                        "--ipsw",
                        "latest",
                        "--cpus",
                        "4",
                        "--memory",
                        "8",
                        "--resolution",
                        "1280x800",
                        "--ssh-port",
                        "2245",
                        "--ssh-user",
                        "builder",
                        "--no-network",
                        "--start",
                        "--json",
                    ]
                )
                == 0
            )
            payload = json.loads(capsys.readouterr().out)
            assert payload["name"] == "ios27"
            _, kwargs = mock_create.call_args
            assert kwargs["network"] is False
            assert kwargs["start"] is True
            assert kwargs["cpus"] == 4
            assert kwargs["ssh_port"] == 2245
            assert kwargs["ssh_user"] == "builder"

        with patch(
            "simbox.cli.VmManager.pause_vm_qmp",
            return_value={"running": False, "status": "paused"},
        ):
            assert main(["vm", "pause", "ios27", "--json"]) == 0
            assert json.loads(capsys.readouterr().out)["status"] == "paused"

        with patch(
            "simbox.cli.VmManager.resume_vm_qmp",
            return_value={"running": True, "status": "running"},
        ):
            assert main(["vm", "unpause", "ios27", "--json"]) == 0
            assert json.loads(capsys.readouterr().out)["running"] is True

        out_png = tmp_path / "screen.png"
        with patch("simbox.cli.VmManager.screendump_vm", return_value=out_png):
            assert main(["vm", "screendump", "ios27", "--out", str(out_png), "--json"]) == 0
            data = json.loads(capsys.readouterr().out)
            assert data["ok"] is True
            assert data["format"] == "png"

    def test_vm_lifecycle_debloat_bootstrap_and_snapshots(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        eacs_res = EacsResult(
            vm_name="ios27",
            completed=False,
            needs_another_boot=True,
            message="needs another boot\n",
            raw_output="retry",
        )
        snap_raw = "name   taken                space\nclean  2026-12-08 10:00:00  4.2 GiB\n"
        with (
            patch("simbox.cli.VmManager.show_vm", return_value="VM: ios27\n"),
            patch("simbox.cli.VmManager.start_vm", return_value="started\n"),
            patch("simbox.cli.VmManager.stop_vm", return_value="stopped\n"),
            patch("simbox.cli.VmManager.resume_vm", return_value="resumed\n"),
            patch("simbox.cli.VmManager.delete_vm", return_value="deleted\n"),
            patch("simbox.cli.VmManager.eject_installer", return_value="ejected\n"),
            patch("simbox.cli.VmManager.dump_command", return_value="qemu-system-aarch64 ...\n"),
            patch("simbox.cli.VmManager.finish_eacs", return_value=eacs_res),
            patch(
                "simbox.cli.IphoneBridge.run_guest_script",
                return_value="script ok\n",
            ) as mock_script,
            patch("simbox.cli.VmManager.snapshot_list", return_value=snap_raw),
            patch("simbox.cli.VmManager.snapshot_take", return_value="taken\n"),
            patch("simbox.cli.VmManager.snapshot_restore", return_value="restored\n"),
            patch("simbox.cli.VmManager.snapshot_delete", return_value="deleted\n"),
        ):
            assert main(["vm", "show", "ios27"]) == 0
            assert main(["vm", "start", "ios27", "--headless"]) == 0
            assert main(["vm", "stop", "ios27", "--force", "--timeout", "15"]) == 0
            assert main(["vm", "resume", "ios27"]) == 0
            assert main(["vm", "delete", "ios27", "--keep-files"]) == 0
            assert main(["vm", "eject", "ios27"]) == 0
            assert main(["vm", "command", "ios27"]) == 0
            assert main(["vm", "finish-eacs", "ios27"]) == 0
            capsys.readouterr()
            assert main(["vm", "finish-eacs", "ios27", "--json"]) == 0
            eacs_json = json.loads(capsys.readouterr().out)
            assert eacs_json["needs_another_boot"] is True
            assert main(["vm", "debloat", "ios27", "--user", "dev", "--port", "2229"]) == 0
            assert main(["vm", "bootstrap", "ios27", "--boot"]) == 0
            assert main(["snapshot", "list", "ios27"]) == 0
            capsys.readouterr()
            assert main(["snapshot", "list", "ios27", "--json"]) == 0
            snap_json = json.loads(capsys.readouterr().out)
            assert snap_json[0]["name"] == "clean"
            assert snap_json[0]["created_at"] == "2026-12-08 10:00:00"
            assert main(["snapshot", "take", "ios27", "clean"]) == 0
            assert main(["snapshot", "restore", "ios27", "clean"]) == 0
            assert main(["snapshot", "delete", "ios27", "clean"]) == 0

            assert mock_script.call_count == 2
            assert mock_script.call_args_list[0].args[0].name == "debloat-macos.sh"
            assert mock_script.call_args_list[1].args[0].name == "bootstrap-simulator.sh"
            assert mock_script.call_args_list[1].kwargs["args"] == ["--boot"]

    @pytest.mark.parametrize(
        "argv",
        [
            ["vm", "create", "ios27", "--profile", "macos26-x64", "--disk", "", "--json"],
            ["vm", "create", "ios27", "--profile", "macos26-x64", "--opencore", "", "--json"],
            ["vm", "create", "ios27", "--profile", "macos27-arm64", "--ipsw", "", "--json"],
            ["vm", "create", "ios27", "--profile", "macos26-x64", "--macos", "", "--json"],
            ["vm", "command", "ios27", "--output", ""],
            ["iphone", "status", "ios27", "--identity", "", "--json"],
        ],
    )
    def test_empty_string_cli_flags_are_rejected(
        self,
        argv: list[str],
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        # Ensure disk check / binary lookup aren't what fail for --ipsw / --macos
        with (
            patch("simbox.vm.VmManager._require_reims_ctl", return_value=Path("/bin/reims-ctl")),
            patch("simbox.vm._ensure_free_disk_space"),
        ):
            rc = main(argv)
        assert rc == 1
        captured = capsys.readouterr()
        if "--json" in argv:
            payload = json.loads(captured.out)
            assert payload["ok"] is False
        else:
            assert "error:" in captured.err


class TestIphoneCliCommands:
    def test_iphone_subcommands(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        env = GuestEnvironmentInfo(
            macos_version="27.2.1",
            macos_build="26B131",
            arch="arm64",
            xcode_version="Xcode 18.0",
            simctl_available=True,
            runtimes=["iOS 27.2"],
        )
        devices = [
            SimulatorDevice(
                udid="12345678-1234-1234-1234-1234567890AB",
                name="simbox-iphone",
                state="Booted",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            )
        ]
        shot_path = tmp_path / "sim.png"

        with (
            patch("simbox.cli.IphoneBridge.check_environment", return_value=env),
            patch("simbox.cli.IphoneBridge.list_devices", return_value=devices),
            patch("simbox.cli.IphoneBridge.boot", return_value="Booted"),
            patch("simbox.cli.IphoneBridge.shutdown", return_value="Shutdown"),
            patch("simbox.cli.IphoneBridge.install_app", return_value="Installed"),
            patch("simbox.cli.IphoneBridge.launch_app", return_value="com.x10x.app: 123"),
            patch("simbox.cli.IphoneBridge.open_url", return_value="Opened"),
            patch("simbox.cli.IphoneBridge.screenshot", return_value=shot_path),
        ):
            assert main(["iphone", "status", "ios27", "--json"]) == 0
            assert json.loads(capsys.readouterr().out)["macos_version"] == "27.2.1"

            assert main(["iphone", "list", "ios27", "--json"]) == 0
            assert json.loads(capsys.readouterr().out)[0]["name"] == "simbox-iphone"

            assert main(["iphone", "boot", "ios27", "simbox-iphone"]) == 0
            assert main(["iphone", "shutdown", "ios27", "booted"]) == 0
            assert main(["iphone", "install", "ios27", "booted", str(tmp_path / "A.app")]) == 0
            assert main(["iphone", "launch", "ios27", "booted", "com.x10x.app"]) == 0
            assert main(["iphone", "open-url", "ios27", "booted", "exp://127.0.0.1:8081"]) == 0
            assert main(["iphone", "screenshot", "ios27", "booted", "--out", str(shot_path)]) == 0
            assert "Saved iOS Simulator screenshot" in capsys.readouterr().out

            assert (
                main(["iphone", "screenshot", "ios27", "booted", "--out", str(shot_path), "--json"])
                == 0
            )
            shot_json = json.loads(capsys.readouterr().out)
            assert shot_json == {"ok": True, "path": str(shot_path)}

        assert main(["iphone", "ssh-config", "ios27", "--port", "2225", "--user", "admin"]) == 0
        stanza = capsys.readouterr().out
        assert "Host simbox-ios27" in stanza
        assert "Port 2225" in stanza
        assert "User admin" in stanza


class TestMilestone3CliCommands:
    def test_engine_install_disable_spice_flag(self) -> None:
        fake_status = EngineStatus(
            installed=True,
            version=None,
            tag="master",
            source="source",
            engine_root=Path("/tmp/src"),
            reims_ctl=Path("/tmp/bin/reims-ctl"),
            qemu_x86_64=None,
            qemu_aarch64=None,
            tools={},
            manifest_path=None,
        )
        with patch("simbox.cli.install_engine_from_source", return_value=fake_status) as mock_src:
            assert main(["engine", "install", "--from-source", "--disable-spice"]) == 0
            _, kwargs = mock_src.call_args
            assert kwargs == {"ref": "master", "disable_spice": True}

    def test_vm_wait_eacs_and_benchmark_cli(self, capsys: pytest.CaptureFixture[str]) -> None:
        mon_ok = EacsMonitorResult(
            vm_name="macos27",
            attempts=1,
            completed=True,
            snapshot_taken=True,
            elapsed_seconds=45.2,
            serial_tail="done",
            message="EACS finished",
        )
        with patch("simbox.cli.orchestrate_eacs_first_boot", return_value=mon_ok) as mock_eacs:
            assert (
                main(
                    [
                        "vm",
                        "wait-eacs",
                        "macos27",
                        "--max-attempts",
                        "4",
                        "--timeout",
                        "600",
                        "--no-snapshots",
                        "--json",
                    ]
                )
                == 0
            )
            payload = json.loads(capsys.readouterr().out)
            assert payload["completed"] is True
            _, kwargs = mock_eacs.call_args
            assert kwargs == {
                "max_attempts": 4,
                "timeout_seconds": 600.0,
                "take_snapshots": False,
            }

        bench = BenchmarkReport(
            vm_name="macos26",
            profile="macos26-x64",
            arch="x86_64",
            qmp_screendump_ms=38.4,
            screendump_bytes=80000,
            ssh_rtt_ms=52.1,
            simctl_list_ms=190.0,
            gpu_telemetry=GpuTelemetry(gpu_name="AMD Radeon", driver="radv Mesa"),
            smooth_verdict="smooth",
            notes=["KVM smooth"],
        )
        with patch("simbox.cli.run_vm_benchmark", return_value=bench) as mock_bench:
            assert (
                main(["vm", "benchmark", "macos26", "--samples", "5", "--port", "2223", "--json"])
                == 0
            )
            data = json.loads(capsys.readouterr().out)
            assert data["smooth_verdict"] == "smooth"
            assert mock_bench.call_args.kwargs["samples"] == 5

            assert main(["vm", "benchmark", "macos26"]) == 0
            assert "Benchmark Report for VM 'macos26'" in capsys.readouterr().out

    def test_drivers_inspect_and_stage_cli(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        src_dir = tmp_path / "reims-src"
        src_dir.mkdir()
        art = DriverArtifact(
            name="Graft.kext",
            arch="x86_64",
            path=src_dir / "Graft.kext",
            sha256="a" * 64,
            size_bytes=1234,
        )
        manifest = DriverBundleManifest(
            profile="macos27-x64-hybrid",
            arch="x86_64",
            reims_commit="8935e14",
            artifacts=[art],
            opencore_kext_entries=[{"BundlePath": "Graft.kext"}],
            created_at="2026-12-08T19:00:00+00:00",
        )
        out_dir = tmp_path / "staged"

        with (
            patch("simbox.cli.resolve_reims_source_dir", return_value=src_dir) as mock_resolve,
            patch("simbox.cli.inspect_reims_guest_drivers", return_value=[art]) as mock_inspect,
        ):
            assert main(["drivers", "inspect", "--reims-src", str(src_dir), "--json"]) == 0
            payload = json.loads(capsys.readouterr().out)
            assert payload["artifacts"][0]["name"] == "Graft.kext"
            assert mock_resolve.call_args.args[1] == src_dir
            mock_inspect.assert_called_with(src_dir)

            assert main(["drivers", "inspect"]) == 0
            assert "Graft.kext" in capsys.readouterr().out
            assert mock_resolve.call_args.args[1] is None
            mock_inspect.assert_called_with(src_dir)

        with patch("simbox.cli.stage_hybrid_driver_overlay", return_value=manifest) as mock_stage:
            argv = [
                "drivers",
                "stage",
                "--out",
                str(out_dir),
                "--reims-src",
                str(src_dir),
                "--json",
            ]
            assert main(argv) == 0
            data = json.loads(capsys.readouterr().out)
            assert data["profile"] == "macos27-x64-hybrid"
            assert mock_stage.call_args.args[1] == out_dir
            assert mock_stage.call_args.kwargs["reims_src_dir"] == src_dir

            assert main(["drivers", "stage", "--out", str(out_dir)]) == 0
            assert "install-reims-overlay.sh" in capsys.readouterr().out
            assert mock_stage.call_args.args[1] == out_dir
            assert mock_stage.call_args.kwargs["reims_src_dir"] is None

    def test_iphone_smoke_test_cli(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        passed_res = SmokeTestResult(
            vm_name="ios27",
            device_udid="12345678-1234-1234-1234-1234567890AB",
            device_name="iPhone 17 Pro",
            runtime="iOS 27.2",
            url_opened="exp://127.0.0.1:8081",
            screenshot_path=tmp_path / "smoke.png",
            screenshot_bytes=4096,
            non_blank=True,
            elapsed_seconds=3.4,
            steps=[{"step": "verify_png", "ok": True, "detail": "ok"}],
            passed=True,
            error=None,
        )
        failed_res = SmokeTestResult(
            vm_name="ios27",
            device_udid=None,
            device_name=None,
            runtime=None,
            url_opened=None,
            screenshot_path=None,
            screenshot_bytes=0,
            non_blank=False,
            elapsed_seconds=1.1,
            steps=[],
            passed=False,
            error="blank frame",
        )

        with patch("simbox.cli.run_iphone_smoke_test", return_value=passed_res) as mock_smoke:
            assert (
                main(
                    [
                        "iphone",
                        "smoke-test",
                        "ios27",
                        "--device",
                        "iPhone 17 Pro",
                        "--url",
                        "exp://127.0.0.1:8081",
                        "--out",
                        str(tmp_path / "smoke.png"),
                        "--json",
                    ]
                )
                == 0
            )
            payload = json.loads(capsys.readouterr().out)
            assert payload["ok"] is True
            assert payload["passed"] is True
            assert mock_smoke.call_args.kwargs["test_url"] == "exp://127.0.0.1:8081"
            assert mock_smoke.call_args.kwargs["settle_seconds"] == 2.0

            # Without --url, CLI passes test_url=None so run_iphone_smoke_test can decide default
            rc_no_url = main(
                [
                    "iphone",
                    "smoke-test",
                    "ios27",
                    "--bundle-id",
                    "com.x10x.app",
                    "--settle",
                    "0",
                    "--json",
                ]
            )
            assert rc_no_url == 0
            capsys.readouterr()
            assert mock_smoke.call_args.kwargs["test_url"] is None
            assert mock_smoke.call_args.kwargs["settle_seconds"] == 0.0

            rc_settle = main(["iphone", "smoke-test", "ios27", "--settle", "3.5", "--json"])
            assert rc_settle == 0
            capsys.readouterr()
            assert mock_smoke.call_args.kwargs["settle_seconds"] == 3.5

        with patch("simbox.cli.run_iphone_smoke_test", return_value=failed_res):
            assert main(["iphone", "smoke-test", "ios27"]) == 1
            assert "FAIL" in capsys.readouterr().out
            assert main(["iphone", "smoke-test", "ios27", "--json"]) == 1
            fail_payload = json.loads(capsys.readouterr().out)
            assert fail_payload["ok"] is False

    @pytest.mark.parametrize(
        "argv",
        [
            ["drivers", "inspect", "--reims-src", "", "--json"],
            ["drivers", "stage", "--out", "", "--json"],
            ["drivers", "stage", "--out", "/tmp/stage", "--reims-src", "", "--json"],
            ["iphone", "smoke-test", "ios27", "--device", "", "--json"],
            ["iphone", "smoke-test", "ios27", "--url", "", "--json"],
            ["iphone", "smoke-test", "ios27", "--app", "", "--json"],
            ["iphone", "smoke-test", "ios27", "--bundle-id", "", "--json"],
            ["iphone", "smoke-test", "ios27", "--out", "", "--json"],
            ["iphone", "smoke-test", "ios27", "--settle", "-1", "--json"],
            ["iphone", "smoke-test", "ios27", "--settle", "nan", "--json"],
            ["iphone", "smoke-test", "ios27", "--settle", "inf", "--json"],
            ["iphone", "smoke-test", "ios27", "--settle", "61", "--json"],
        ],
    )
    def test_m3_cli_rejects_empty_string_flags(
        self, argv: list[str], capsys: pytest.CaptureFixture[str]
    ) -> None:
        rc = main(argv)
        assert rc == 1
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is False
        assert payload.get("type") in ("DriverError", "IphoneBridgeError")
        assert "steps" not in payload
