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
from simbox.optimize import OptimizeReport, OptimizeStep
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

        with patch("simbox.cli.install_engine_from_source", return_value=fake_status) as mock_src:
            assert (
                main(
                    [
                        "engine",
                        "install",
                        "--from-source",
                        "--native",
                        "--no-optimize-tcg",
                    ]
                )
                == 0
            )
            mock_src.assert_called_once()
            _, kwargs = mock_src.call_args
            assert kwargs == {"ref": "master", "native_cpu": True, "optimize_tcg": False}

    @pytest.mark.parametrize(
        "argv",
        [
            ["engine", "install", "--ref", "main", "--json"],
            ["engine", "install", "--disable-spice", "--json"],
            ["engine", "install", "--native", "--json"],
            ["engine", "install", "--no-optimize-tcg", "--json"],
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
            assert main(["vm", "debloat", "ios27", "--minimal-ui"]) == 0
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

            assert mock_script.call_count == 3
            assert mock_script.call_args_list[0].args[0].name == "debloat-macos.sh"
            assert mock_script.call_args_list[0].kwargs["args"] == []
            assert mock_script.call_args_list[1].args[0].name == "debloat-macos.sh"
            assert mock_script.call_args_list[1].kwargs["args"] == ["--minimal-ui"]
            assert mock_script.call_args_list[2].args[0].name == "bootstrap-simulator.sh"
            assert mock_script.call_args_list[2].kwargs["args"] == ["--boot"]
            assert mock_script.call_args_list[2].kwargs["timeout"] > 600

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
                main(
                    [
                        "vm",
                        "benchmark",
                        "macos26",
                        "--samples",
                        "5",
                        "--format",
                        "png",
                        "--port",
                        "2223",
                        "--json",
                    ]
                )
                == 0
            )
            data = json.loads(capsys.readouterr().out)
            assert data["smooth_verdict"] == "smooth"
            assert mock_bench.call_args.kwargs["samples"] == 5
            assert mock_bench.call_args.kwargs["screendump_format"] == "png"

            assert main(["vm", "benchmark", "macos26"]) == 0
            out_text = capsys.readouterr().out
            assert "Benchmark Report for VM 'macos26'" in out_text
            assert ", ppm)" in out_text
            assert mock_bench.call_args.kwargs["screendump_format"] == "ppm"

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

    def test_wave2_vm_standby_wake_pin_optimize_start_pin_and_debloat(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        from simbox.optimize import OptimizeReport, OptimizeStep, PinResult
        from simbox.vm import VmWakeResult

        reims_data = tmp_path / "reims"
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))
        vm_dir = reims_data / "vms" / "reims-unreg"
        vm_dir.mkdir(parents=True)
        (vm_dir / "vm.toml").write_text("[network]\nssh_port = 2299\n", encoding="utf-8")

        # 1. _build_ssh_config falls back to vm.toml ssh_port when VM is not in state.json
        assert main(["iphone", "ssh-config", "reims-unreg"]) == 0
        ssh_stanza = capsys.readouterr().out
        assert "Port 2299" in ssh_stanza

        # 2. vm standby
        with patch(
            "simbox.cli.VmManager.standby_vm",
            return_value={
                "vm_name": "macos26",
                "status": "paused",
                "running": False,
                "elapsed_ms": 4.2,
            },
        ) as mock_standby:
            assert main(["vm", "standby", "macos26", "--json"]) == 0
            data = json.loads(capsys.readouterr().out)
            assert data["ok"] is True
            assert data["status"] == "paused"
            mock_standby.assert_called_once_with("macos26")

        # 3. vm wake (default headless=True, --windowed sets headless=False, --pin, --wait-ssh)
        fake_wake = VmWakeResult(
            vm_name="macos26",
            action="resumed",
            status={"running": True, "status": "running"},
            elapsed_ms=12.5,
            ssh_ready_ms=80.0,
            pinned=True,
            pin_result={"pid": 42},
        )
        with patch("simbox.cli.VmManager.wake_vm", return_value=fake_wake) as mock_wake:
            assert (
                main(
                    [
                        "vm",
                        "wake",
                        "macos26",
                        "--wait-ssh",
                        "--pin",
                        "--timeout",
                        "45",
                        "--json",
                    ]
                )
                == 0
            )
            wake_json = json.loads(capsys.readouterr().out)
            assert wake_json["ok"] is True
            assert wake_json["action"] == "resumed"
            assert mock_wake.call_args.kwargs["headless"] is True
            assert mock_wake.call_args.kwargs["wait_ssh"] is True
            assert mock_wake.call_args.kwargs["pin"] is True
            assert mock_wake.call_args.kwargs["timeout"] == 45.0

            assert main(["vm", "wake", "macos26", "--windowed"]) == 0
            assert "Woke VM 'macos26'" in capsys.readouterr().out
            assert mock_wake.call_args.kwargs["headless"] is False

        # 4. vm pin
        fake_pin = PinResult("macos26", 4242, {0: 0, 1: 1}, 3, (4, 5))
        with patch("simbox.cli.pin_vm_threads", return_value=fake_pin) as mock_pin:
            assert main(["vm", "pin", "macos26", "--json"]) == 0
            pin_json = json.loads(capsys.readouterr().out)
            assert pin_json["ok"] is True
            assert pin_json["pid"] == 4242
            mock_pin.assert_called_once()

            assert main(["vm", "pin", "macos26"]) == 0
            assert "Pinned VM 'macos26'" in capsys.readouterr().out

        # 5. vm start --pin
        with patch("simbox.cli.VmManager.start_vm", return_value="started\n") as mock_start:
            assert main(["vm", "start", "macos26", "--headless", "--pin"]) == 0
            capsys.readouterr()
            mock_start.assert_called_once_with("macos26", headless=True, pin=True)

        # 6. vm optimize
        fake_opt = OptimizeReport(
            vm_name="macos26",
            vm_dir=vm_dir,
            profile="q35-x86_64",
            running=False,
            steps=(OptimizeStep("btrfs_compression", "applied", "compression=none"),),
        )
        with patch("simbox.cli.optimize_vm", return_value=fake_opt) as mock_opt:
            assert (
                main(
                    [
                        "vm",
                        "optimize",
                        "macos26",
                        "--cpus",
                        "4",
                        "--memory",
                        "8",
                        "--disk-controller",
                        "virtio",
                        "--no-pin",
                        "--no-cpuid",
                        "--keep-log-level",
                        "--no-shader-cache",
                        "--json",
                    ]
                )
                == 0
            )
            opt_json = json.loads(capsys.readouterr().out)
            assert opt_json["ok"] is True
            kw = mock_opt.call_args.kwargs
            assert kw["cpus"] == 4
            assert kw["memory_gb"] == 8
            assert kw["disk_controller"] == "virtio"
            assert kw["pin"] is False
            assert kw["cpuid"] is False
            assert kw["tune_log_level"] is False
            assert kw["shader_cache"] is False

            assert main(["vm", "optimize", "macos26"]) == 0
            assert "Optimization Report for VM 'macos26'" in capsys.readouterr().out

        # 7. vm debloat --no-sim-tune and --sim-udid validation & passthrough
        with patch("simbox.cli.IphoneBridge.run_guest_script", return_value="ok\n") as mock_script:
            assert (
                main(
                    [
                        "vm",
                        "debloat",
                        "macos26",
                        "--no-sim-tune",
                        "--sim-udid",
                        "AABBCCDD-1111-2222-3333-444455556666",
                    ]
                )
                == 0
            )
            capsys.readouterr()
            assert mock_script.call_args.kwargs["args"] == [
                "--no-sim-tune",
                "--sim-udid",
                "AABBCCDD-1111-2222-3333-444455556666",
            ]

            assert main(["vm", "debloat", "macos26", "--restore-ui"]) == 0
            capsys.readouterr()
            assert mock_script.call_args.kwargs["args"] == ["--restore-ui"]

        assert main(["vm", "debloat", "macos26", "--minimal-ui", "--restore-ui"]) == 1
        assert "Cannot combine --minimal-ui with --restore-ui" in capsys.readouterr().err

        assert main(["vm", "debloat", "macos26", "--sim-udid=-bad"]) == 1
        assert "Invalid --sim-udid" in capsys.readouterr().err
        assert main(["vm", "debloat", "macos26", "--sim-udid", ""]) == 1
        assert "Invalid --sim-udid" in capsys.readouterr().err
        assert main(["vm", "debloat", "macos26", "--sim-udid", "bad;cmd"]) == 1
        assert "Invalid --sim-udid" in capsys.readouterr().err
        assert main(["vm", "debloat", "macos26", "--sim-udid", "AABBCCDD"]) == 1
        assert "Invalid --sim-udid" in capsys.readouterr().err

    def test_wave2_cli_flag_conflicts_json_errors_and_corrupt_vm_toml_fallback(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        # 1. --headless + --windowed on vm wake emits JSON error envelope under --json
        assert main(["vm", "wake", "macos26", "--headless", "--windowed", "--json"]) == 1
        wake_conflict = json.loads(capsys.readouterr().out)
        assert wake_conflict["ok"] is False
        assert wake_conflict["type"] == "VmError"
        assert "--headless" in wake_conflict["error"]

        # 2. vm wake rejects --user/--port/--identity when --wait-ssh is omitted
        for ssh_flag in (["--user", "alice"], ["--port", "2299"], ["--identity", "/tmp/k"]):
            assert main(["vm", "wake", "macos26", *ssh_flag, "--json"]) == 1
            err_payload = json.loads(capsys.readouterr().out)
            assert err_payload["ok"] is False
            assert err_payload["type"] == "VmError"
            assert "--wait-ssh" in err_payload["error"]

        # 3. vm optimize rejects guest/SSH flags when --guest is omitted
        for guest_flag in (
            ["--minimal-ui"],
            ["--no-sim-tune"],
            ["--user", "alice"],
            ["--port", "2299"],
            ["--identity", "/tmp/k"],
        ):
            assert main(["vm", "optimize", "macos26", *guest_flag, "--json"]) == 1
            err_payload = json.loads(capsys.readouterr().out)
            assert err_payload["ok"] is False
            assert err_payload["type"] == "VmError"
            assert "--guest" in err_payload["error"]

        # 4. Corrupted vm.toml falls back cleanly to default port 2222 without double state read
        reims_data = tmp_path / "reims_corrupt"
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))
        bad_vm_dir = reims_data / "vms" / "broken-vm"
        bad_vm_dir.mkdir(parents=True)
        (bad_vm_dir / "vm.toml").write_bytes(b"\xff\xfenot-valid-toml")
        with patch("simbox.cli.get_vm_record", return_value=None) as mock_rec:
            assert main(["iphone", "ssh-config", "broken-vm"]) == 0
        stanza = capsys.readouterr().out
        assert "Port 2222" in stanza
        mock_rec.assert_called_once()

        # 5. Unregistered VM with network.enabled = false rejects implicit SSH port resolution
        #    (even when ssh_port is retained in vm.toml), while explicit --port still succeeds.
        no_net_dir = reims_data / "vms" / "offline-vm"
        no_net_dir.mkdir(parents=True)
        (no_net_dir / "vm.toml").write_text(
            "[network]\nenabled = false\nssh_port = 2299\n",
            encoding="utf-8",
        )
        assert main(["iphone", "ssh-config", "offline-vm"]) == 1
        err_out = capsys.readouterr().err
        assert "networking disabled" in err_out
        assert "--port" in err_out

        assert main(["iphone", "status", "offline-vm", "--json"]) == 1
        err_json = json.loads(capsys.readouterr().out)
        assert err_json["ok"] is False
        assert err_json["type"] == "SshError"
        assert "networking disabled" in err_json["error"]

        assert main(["iphone", "ssh-config", "offline-vm", "--port", "2255"]) == 0
        explicit_stanza = capsys.readouterr().out
        assert "Port 2255" in explicit_stanza

        # 6. Registered VM with network.enabled = false in vm.toml ALSO rejects implicit SSH
        #    resolution (never silently falls back to stale state.json ssh_port), while explicit
        #    --port still succeeds.
        from simbox.paths import SimboxPaths
        from simbox.vm import VmRecord, register_vm

        register_vm(
            SimboxPaths(),
            VmRecord(
                name="offline-reg",
                profile="macos26-x64",
                arch="x86_64",
                ssh_port=2222,
            ),
        )
        no_net_reg_dir = reims_data / "vms" / "offline-reg"
        no_net_reg_dir.mkdir(parents=True)
        (no_net_reg_dir / "vm.toml").write_text(
            "[network]\nenabled = false\nssh_port = 2222\n",
            encoding="utf-8",
        )
        assert main(["iphone", "ssh-config", "offline-reg"]) == 1
        reg_err = capsys.readouterr().err
        assert "networking disabled" in reg_err
        assert "--port" in reg_err

        assert main(["iphone", "status", "offline-reg", "--json"]) == 1
        reg_err_json = json.loads(capsys.readouterr().out)
        assert reg_err_json["ok"] is False
        assert reg_err_json["type"] == "SshError"
        assert "networking disabled" in reg_err_json["error"]

        assert main(["iphone", "ssh-config", "offline-reg", "--port", "2266"]) == 0
        assert "Port 2266" in capsys.readouterr().out


class TestWave3CliCommands:
    def test_vm_jit_stats_text_and_json_for_tcg_and_kvm(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import contextlib

        tcg_stats = {
            "tcg_active": True,
            "gen_code_bytes": 536870912,
            "tb_capacity_bytes": 2147483648,
            "utilization_pct": 25.0,
            "tb_count": 123456,
            "tb_flush_count": 1,
            "tb_invalidate_count": 789,
            "tlb_full_flushes": 100,
            "tlb_partial_flushes": 200,
            "tlb_elided_flushes": 300,
            "message": None,
        }
        kvm_stats = {
            "tcg_active": False,
            "gen_code_bytes": None,
            "tb_capacity_bytes": None,
            "utilization_pct": None,
            "tb_count": None,
            "tb_flush_count": None,
            "tb_invalidate_count": None,
            "tlb_full_flushes": None,
            "tlb_partial_flushes": None,
            "tlb_elided_flushes": None,
            "message": "JIT information is only available with accel=tcg",
        }

        class _FakeQmp:
            def __init__(self, payload: dict[str, object]) -> None:
                self._payload = payload

            def query_jit_stats(self) -> dict[str, object]:
                return dict(self._payload)

        @contextlib.contextmanager
        def fake_tcg_session(_self: object, _name: str, **_kwargs: object) -> object:
            yield _FakeQmp(tcg_stats)

        @contextlib.contextmanager
        def fake_kvm_session(_self: object, _name: str, **_kwargs: object) -> object:
            yield _FakeQmp(kvm_stats)

        with patch("simbox.cli.VmManager.qmp_session", fake_tcg_session):
            assert main(["vm", "jit-stats", "macos27"]) == 0
            text_out = capsys.readouterr().out
            assert "TCG JIT Stats for VM 'macos27' (active)" in text_out
            assert "512.0 / 2048.0 MiB" in text_out
            assert "25.00%" in text_out
            assert "123,456" in text_out

            assert main(["vm", "jit-stats", "macos27", "--json"]) == 0
            json_out = json.loads(capsys.readouterr().out)
            assert json_out["ok"] is True
            assert json_out["vm_name"] == "macos27"
            assert json_out["tcg_active"] is True
            assert json_out["tb_capacity_bytes"] == 2147483648

        with patch("simbox.cli.VmManager.qmp_session", fake_kvm_session):
            assert main(["vm", "jit-stats", "macos26"]) == 0
            kvm_out = capsys.readouterr().out
            assert "inactive" in kvm_out
            assert "accel=tcg" in kvm_out

            assert main(["vm", "jit-stats", "macos26", "--json"]) == 0
            kvm_json = json.loads(capsys.readouterr().out)
            assert kvm_json["ok"] is True
            assert kvm_json["vm_name"] == "macos26"
            assert kvm_json["tcg_active"] is False
            assert kvm_json["gen_code_bytes"] is None

        # Error exit returns exit code 1 and structured {"ok": False, ...} under --json
        from simbox.errors import QmpError

        @contextlib.contextmanager
        def fake_err_session(_self: object, _name: str, **_kwargs: object) -> object:
            raise QmpError("QMP socket not found", hint="Start the VM first.")
            yield  # pragma: no cover

        with patch("simbox.cli.VmManager.qmp_session", fake_err_session):
            assert main(["vm", "jit-stats", "macos27", "--json"]) == 1
            err_json = json.loads(capsys.readouterr().out)
            assert err_json["ok"] is False
            assert err_json["type"] == "QmpError"
            assert "QMP socket not found" in err_json["error"]

            assert main(["vm", "jit-stats", "macos27"]) == 1
            err_text = capsys.readouterr().err
            assert "QMP socket not found" in err_text

        # _format_jit_stats rejects bools and non-finite utilization_pct cleanly
        from simbox.cli import _format_jit_stats

        bool_out = _format_jit_stats(
            "macos27",
            {
                "tcg_active": True,
                "gen_code_bytes": True,
                "tb_capacity_bytes": True,
                "utilization_pct": True,
            },
        )
        assert "TB Cache:       -" in bool_out

        nan_out = _format_jit_stats(
            "macos27",
            {
                "tcg_active": True,
                "gen_code_bytes": 1024 * 1024,
                "tb_capacity_bytes": 2 * 1024 * 1024,
                "utilization_pct": float("nan"),
            },
        )
        assert "1.0 / 2.0 MiB" in nan_out
        assert "nan" not in nan_out.lower()

        inf_out = _format_jit_stats(
            "macos27",
            {
                "tcg_active": True,
                "gen_code_bytes": 1024 * 1024,
                "tb_capacity_bytes": 2 * 1024 * 1024,
                "utilization_pct": float("inf"),
            },
        )
        assert "inf" not in inf_out.lower()

    def test_engine_status_displays_wave3_build_metadata(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        status = EngineStatus(
            installed=True,
            version=None,
            tag="master",
            source="source",
            engine_root=Path("/tmp/src"),
            reims_ctl=Path("/tmp/bin/reims-ctl"),
            qemu_x86_64=Path("/tmp/qemu/qemu-system-x86_64"),
            qemu_aarch64=Path("/tmp/qemu/qemu-system-aarch64"),
            tools={},
            manifest_path=Path("/tmp/source-manifest.json"),
            tcg_tb_size_mb=2048,
            native_cpu=True,
            qemu_native_march=True,
            rust_native_cpu=True,
            qom_cast_debug_disabled=True,
            io_uring_enabled=True,
        )
        with patch("simbox.cli.get_engine_status", return_value=status):
            assert main(["engine", "status"]) == 0
            out = capsys.readouterr().out
            assert "2048 MiB" in out
            assert "Native CPU:" in out
            assert "yes" in out
            assert "QOM Cast Debug:" in out
            assert "Linux io_uring:" in out
            assert "enabled" in out

        # Partial native targeting + auto io_uring + restore warning rendering
        partial_status = EngineStatus(
            installed=True,
            version=None,
            tag="master",
            source="source",
            engine_root=Path("/tmp/src"),
            reims_ctl=Path("/tmp/bin/reims-ctl"),
            qemu_x86_64=Path("/tmp/qemu/qemu-system-x86_64"),
            qemu_aarch64=Path("/tmp/qemu/qemu-system-aarch64"),
            tools={},
            manifest_path=Path("/tmp/source-manifest.json"),
            tcg_tb_size_mb=None,
            native_cpu=False,
            qemu_native_march=True,
            rust_native_cpu=False,
            qom_cast_debug_disabled=False,
            io_uring_enabled=None,
            io_uring_state="auto",
            warnings=(
                "Failed to restore host.rs; recover with git -C /tmp/src checkout -- host.rs",
            ),
        )
        with patch("simbox.cli.install_engine_from_source", return_value=partial_status):
            assert main(["engine", "install", "--from-source", "--native"]) == 0
            out_partial = capsys.readouterr().out
            assert "partial (QEMU: native, Rust: non-native)" in out_partial
            assert "auto" in out_partial
            assert "Warnings:" in out_partial
            assert "host.rs" in out_partial

            assert main(["engine", "install", "--from-source", "--native", "--json"]) == 0
            json_partial = json.loads(capsys.readouterr().out)
            assert json_partial["qemu_native_march"] is True
            assert json_partial["rust_native_cpu"] is False
            assert json_partial["native_cpu"] is False
            assert json_partial["io_uring_enabled"] is None
            assert json_partial["io_uring_state"] == "auto"
            assert json_partial["warnings"] == list(partial_status.warnings)

        # Non-native QEMU + native Rust + explicitly disabled io_uring
        rust_only_status = EngineStatus(
            installed=True,
            version=None,
            tag="master",
            source="source",
            engine_root=Path("/tmp/src"),
            reims_ctl=Path("/tmp/bin/reims-ctl"),
            qemu_x86_64=None,
            qemu_aarch64=None,
            tools={},
            manifest_path=Path("/tmp/source-manifest.json"),
            native_cpu=False,
            qemu_native_march=False,
            rust_native_cpu=True,
            io_uring_enabled=False,
            io_uring_state="disabled",
        )
        with patch("simbox.cli.get_engine_status", return_value=rust_only_status):
            assert main(["engine", "status"]) == 0
            out_rust_only = capsys.readouterr().out
            assert "partial (QEMU: non-native, Rust: native)" in out_rust_only
            assert "disabled" in out_rust_only

        # Mixed unknown component states & legacy/missing io_uring_state suppression
        from simbox.cli import _format_engine_status

        def _mk_status(**kwargs: object) -> EngineStatus:
            base: dict[str, object] = {
                "installed": True,
                "version": None,
                "tag": "master",
                "source": "source",
                "engine_root": Path("/tmp/src"),
                "reims_ctl": Path("/tmp/bin/reims-ctl"),
                "qemu_x86_64": None,
                "qemu_aarch64": None,
                "tools": {},
                "manifest_path": Path("/tmp/source-manifest.json"),
            }
            base.update(kwargs)
            return EngineStatus(**base)  # type: ignore[arg-type]

        # (False, None) and (None, False) MUST render "no (...)", never "partial (...)"
        out_q_false = _format_engine_status(
            _mk_status(native_cpu=False, qemu_native_march=False, rust_native_cpu=None)
        )
        assert "no (QEMU: non-native, Rust: unknown)" in out_q_false
        assert "partial (" not in out_q_false
        assert "Linux io_uring:" not in out_q_false

        out_r_false = _format_engine_status(
            _mk_status(native_cpu=False, qemu_native_march=None, rust_native_cpu=False)
        )
        assert "no (QEMU: unknown, Rust: non-native)" in out_r_false
        assert "partial (" not in out_r_false

        # (True, None) and (None, True) render "partial (...)" AND to_dict() reports native_cpu=None
        st_q_true = _mk_status(native_cpu=True, qemu_native_march=True, rust_native_cpu=None)
        out_q_true = _format_engine_status(st_q_true)
        assert "partial (QEMU: native, Rust: unknown)" in out_q_true
        assert st_q_true.to_dict()["native_cpu"] is None

        st_r_true = _mk_status(native_cpu=False, qemu_native_march=None, rust_native_cpu=True)
        out_r_true = _format_engine_status(st_r_true)
        assert "partial (QEMU: unknown, Rust: native)" in out_r_true
        assert st_r_true.to_dict()["native_cpu"] is None

        # Exhaustive 9-combination matrix: text and JSON to_dict() always agree
        expected_matrix: dict[tuple[bool | None, bool | None], tuple[bool | None, str]] = {
            (True, True): (True, "yes"),
            (False, False): (False, "no"),
            (True, False): (False, "partial (QEMU: native, Rust: non-native)"),
            (False, True): (False, "partial (QEMU: non-native, Rust: native)"),
            (True, None): (None, "partial (QEMU: native, Rust: unknown)"),
            (None, True): (None, "partial (QEMU: unknown, Rust: native)"),
            (False, None): (False, "no (QEMU: non-native, Rust: unknown)"),
            (None, False): (False, "no (QEMU: unknown, Rust: non-native)"),
            (None, None): (True, "yes"),
        }
        for (q_flag, r_flag), (exp_json, exp_text) in expected_matrix.items():
            st_case = _mk_status(
                native_cpu=True,
                qemu_native_march=q_flag,
                rust_native_cpu=r_flag,
            )
            assert st_case.to_dict()["native_cpu"] is exp_json
            formatted_case = _format_engine_status(st_case)
            native_line = next(
                line for line in formatted_case.splitlines() if "Native CPU:" in line
            )
            assert native_line.strip().endswith(exp_text)

        # Legacy fallback when both component fields are None
        assert "Native CPU:" in _format_engine_status(_mk_status(native_cpu=True))
        assert "yes" in _format_engine_status(_mk_status(native_cpu=True))
        assert "no" in _format_engine_status(_mk_status(native_cpu=False))

        # vm optimize prints [FAIL] for failed aux compression while showing [DONE] vm_settings
        fail_opt = OptimizeReport(
            vm_name="macos27",
            vm_dir=Path("/tmp/macos27"),
            profile="vmapple-arm64",
            running=False,
            steps=(
                OptimizeStep(
                    "btrfs_aux_compression",
                    "failed",
                    "Failed to set btrfs compression=none on aux.img.trimmed (EACCES)",
                ),
                OptimizeStep("vm_settings", "applied", "Applied cpus=4"),
            ),
            notes=("Failed to disable btrfs compression on auxiliary image(s): aux.img.trimmed",),
        )
        with patch("simbox.cli.optimize_vm", return_value=fail_opt):
            assert main(["vm", "optimize", "macos27", "--cpus", "4"]) == 1
            opt_out = capsys.readouterr().out
            assert "[FAIL] btrfs_aux_compression  Failed to set btrfs" in opt_out
            assert "[DONE] vm_settings            Applied cpus=4" in opt_out

    def test_invalid_reims_data_dir_emits_structured_json_errors(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        simbox_home = tmp_path / "simbox_bad_reims_cli"
        bin_dir = simbox_home / "engine" / "current" / "bin"
        bin_dir.mkdir(parents=True)
        reims_ctl = bin_dir / "reims-ctl"
        reims_ctl.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        reims_ctl.chmod(0o755)
        monkeypatch.setenv("SIMBOX_HOME", str(simbox_home))
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", "~simbox_nonexistent_user_999999/data")

        rc_create = main(["vm", "create", "macos26", "--profile", "macos26-x64", "--json"])
        assert rc_create == 1
        create_payload = json.loads(capsys.readouterr().out)
        assert create_payload["ok"] is False
        assert create_payload["type"] == "VmError"
        assert "REIMS_CTL_DATA_DIR" in create_payload["error"]

        rc_jit = main(["vm", "jit-stats", "macos26", "--json"])
        assert rc_jit == 1
        jit_payload = json.loads(capsys.readouterr().out)
        assert jit_payload["ok"] is False
        assert jit_payload["type"] == "QmpError"
        assert "REIMS_CTL_DATA_DIR" in jit_payload["error"]


class TestWave4LazyCliAndIphoneDuoCommands:
    def test_import_simbox_cli_stays_lazy_without_heavy_submodules(self) -> None:
        import os
        import subprocess
        import sys

        code = (
            "import sys, simbox.cli\n"
            "forbidden = [\n"
            "    'simbox.benchmark', 'simbox.doctor', 'simbox.drivers',\n"
            "    'simbox.engine', 'simbox.iphone', 'simbox.macos27',\n"
            "    'simbox.optimize', 'simbox.smoke', 'simbox.turbo', 'simbox.vm', 'simbox.x86sim',\n"
            "    'importlib.resources', 'http.client', 'urllib.request',\n"
            "    'ssl', 'tarfile',\n"
            "]\n"
            "leaked = [m for m in forbidden if m in sys.modules]\n"
            "assert not leaked, f'eagerly imported: {leaked}'\n"
            "assert simbox.cli.main(['version']) == 0\n"
            # On Python <3.14, importlib.metadata (used to single-source __version__)
            # transitively imports importlib.resources when the version command runs.
            "forbidden_after = (\n"
            "    [m for m in forbidden if m != 'importlib.resources']\n"
            "    if sys.version_info < (3, 14)\n"
            "    else forbidden\n"
            ")\n"
            "leaked_after = [m for m in forbidden_after if m in sys.modules]\n"
            "assert not leaked_after, f'version command imported: {leaked_after}'\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")},
            timeout=15,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr

    def test_wave4_optimize_iphone_displays_posture_screenshot_all_open_ui_and_launch_timeout(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from simbox.iphone import SimulatorDisplay

        # 1. vm optimize --no-jemalloc --keep-legacy-hda
        fake_opt = OptimizeReport(
            vm_name="macos26",
            vm_dir=tmp_path / "vm",
            profile="q35-x86_64",
            running=False,
            steps=(OptimizeStep("jemalloc", "skipped", "Disabled via --no-jemalloc"),),
        )
        with patch("simbox.cli.optimize_vm", return_value=fake_opt) as mock_opt:
            assert (
                main(["vm", "optimize", "macos26", "--no-jemalloc", "--keep-legacy-hda", "--json"])
                == 0
            )
            capsys.readouterr()
            assert mock_opt.call_args.kwargs["enable_jemalloc"] is False
            assert mock_opt.call_args.kwargs["disable_legacy_hda"] is False

        # 2. iphone displays / display posture & power / open-ui / launch --timeout /
        #    screenshot --display & --display all / smoke-test --display
        cover = SimulatorDisplay(
            screen_id="1",
            name="LCD",
            device_name="primary",
            screen_type="Integrated",
            width=1398,
            height=2034,
            scale=3,
            colorspace="DCI-P3",
            unique_id="768F4CAA-6A88-4016-9D58-0E175AAFB4BE",
            role="cover",
        )
        inner = SimulatorDisplay(
            screen_id="3",
            name="LCD-1",
            device_name="primary-1",
            screen_type="Integrated",
            width=2007,
            height=2853,
            scale=3,
            colorspace="sRGB",
            unique_id="E7B67C20-0B27-4507-8572-B4D74D879272",
            role="inner",
        )
        shot_path = tmp_path / "duo.png"
        cover_path = tmp_path / "duo-cover.png"
        inner_path = tmp_path / "duo-inner.png"

        with (
            patch("simbox.cli.IphoneBridge.list_displays", return_value=[cover, inner]),
            patch(
                "simbox.cli.IphoneBridge.set_posture", return_value="Set posture unfolded"
            ) as m_p,
            patch(
                "simbox.cli.IphoneBridge.set_display_power", return_value="Set display 1 off"
            ) as m_pw,
            patch("simbox.cli.IphoneBridge.open_ui", return_value="Opened DeviceHub.app") as m_ui,
            patch("simbox.cli.IphoneBridge.launch_app", return_value="com.app: 42") as m_launch,
            patch("simbox.cli.IphoneBridge.screenshot", return_value=shot_path) as m_shot,
            patch(
                "simbox.cli.IphoneBridge.screenshot_all",
                return_value=[(cover, cover_path), (inner, inner_path)],
            ) as m_shot_all,
            patch(
                "simbox.cli.run_iphone_smoke_test",
                return_value=SmokeTestResult(
                    vm_name="macos27",
                    device_udid="12345678-1234-1234-1234-1234567890AB",
                    device_name="iPhone Duo",
                    runtime="iOS 27.2",
                    url_opened="https://example.com",
                    screenshot_path=shot_path,
                    screenshot_bytes=1234,
                    non_blank=True,
                    elapsed_seconds=1.2,
                    steps=[],
                    passed=True,
                ),
            ) as m_smoke,
        ):
            assert main(["iphone", "displays", "macos27", "booted"]) == 0
            disp_table = capsys.readouterr().out
            assert "1398x2034" in disp_table and "cover" in disp_table and "inner" in disp_table

            assert main(["iphone", "displays", "macos27", "booted", "--json"]) == 0
            disp_json = json.loads(capsys.readouterr().out)
            assert [d["role"] for d in disp_json] == ["cover", "inner"]

            assert (
                main(["iphone", "display", "macos27", "booted", "--posture", "unfolded", "--json"])
                == 0
            )
            posture_json = json.loads(capsys.readouterr().out)
            assert posture_json["ok"] is True and posture_json["posture"] == "unfolded"
            m_p.assert_called_once_with("booted", "unfolded")

            assert (
                main(
                    [
                        "iphone",
                        "display",
                        "macos27",
                        "booted",
                        "--display",
                        "cover",
                        "--power",
                        "off",
                        "--json",
                    ]
                )
                == 0
            )
            power_json = json.loads(capsys.readouterr().out)
            assert power_json["ok"] is True and power_json["power"] == "off"
            m_pw.assert_called_once_with("booted", "cover", False)

            # Invalid iphone display flag combinations rejected cleanly.
            for bad_args in (
                ["iphone", "display", "macos27", "booted", "--json"],
                ["iphone", "display", "macos27", "booted", "--display", "cover", "--json"],
                [
                    "iphone",
                    "display",
                    "macos27",
                    "booted",
                    "--posture",
                    "folded",
                    "--power",
                    "on",
                    "--json",
                ],
            ):
                assert main(bad_args) == 1
                err_json = json.loads(capsys.readouterr().out)
                assert err_json["ok"] is False and err_json["type"] == "IphoneBridgeError"

            assert main(["iphone", "open-ui", "macos27", "--json"]) == 0
            ui_json = json.loads(capsys.readouterr().out)
            assert ui_json["ok"] is True and "DeviceHub.app" in ui_json["message"]
            m_ui.assert_called_once_with(None)

            assert (
                main(["iphone", "launch", "macos27", "booted", "com.app", "--timeout", "90"]) == 0
            )
            capsys.readouterr()
            m_launch.assert_called_once_with("booted", "com.app", timeout=90.0)

            assert (
                main(
                    [
                        "iphone",
                        "screenshot",
                        "macos27",
                        "booted",
                        "--out",
                        str(shot_path),
                        "--display",
                        "inner",
                        "--timeout",
                        "30",
                        "--json",
                    ]
                )
                == 0
            )
            shot_single = json.loads(capsys.readouterr().out)
            assert shot_single == {"ok": True, "path": str(shot_path), "display": "inner"}
            m_shot.assert_called_once_with("booted", shot_path, display="inner", timeout=30.0)

            assert (
                main(
                    [
                        "iphone",
                        "screenshot",
                        "macos27",
                        "booted",
                        "--out",
                        str(shot_path),
                        "--display",
                        "all",
                        "--json",
                    ]
                )
                == 0
            )
            shot_all_json = json.loads(capsys.readouterr().out)
            assert shot_all_json["ok"] is True
            assert len(shot_all_json["captures"]) == 2
            m_shot_all.assert_called_once_with("booted", shot_path, timeout=60.0)

            assert main(["iphone", "smoke-test", "macos27", "--display", "inner", "--json"]) == 0
            capsys.readouterr()
            assert m_smoke.call_args.kwargs["display"] == "inner"

    def test_wave5_iphone_timeout_flags(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from simbox.iphone import IphoneBridge, SimulatorDisplay

        app_dir = tmp_path / "Demo.app"
        app_dir.mkdir()
        displays = [
            SimulatorDisplay(
                screen_id="1",
                name="LCD",
                device_name="primary",
                screen_type="Integrated",
                width=1398,
                height=2034,
                scale=3,
                colorspace="DCI-P3",
                unique_id="768F4CAA-6A88-4016-9D58-0E175AAFB4BE",
                role="cover",
            )
        ]
        with (
            patch.object(IphoneBridge, "list_devices", return_value=[]) as m_list,
            patch.object(IphoneBridge, "boot", return_value="Booted") as m_boot,
            patch.object(IphoneBridge, "shutdown", return_value="Shut down") as m_shut,
            patch.object(IphoneBridge, "install_app", return_value="Installed") as m_inst,
            patch.object(IphoneBridge, "open_url", return_value="Opened") as m_url,
            patch.object(IphoneBridge, "list_displays", return_value=displays) as m_disp,
            patch.object(IphoneBridge, "set_posture", return_value="Set posture") as m_post,
            patch.object(IphoneBridge, "set_display_power", return_value="Set power") as m_pow,
            patch.object(IphoneBridge, "open_ui", return_value="Opened UI") as m_ui,
        ):
            assert main(["iphone", "list", "macos27", "--timeout", "150"]) == 0
            m_list.assert_called_once_with(timeout=150.0)

            assert main(["iphone", "boot", "macos27", "booted", "--timeout", "240"]) == 0
            m_boot.assert_called_once_with("booted", timeout=240.0)

            assert main(["iphone", "shutdown", "macos27", "booted", "--timeout", "90"]) == 0
            m_shut.assert_called_once_with("booted", timeout=90.0)

            assert (
                main(["iphone", "install", "macos27", "booted", str(app_dir), "--timeout", "480"])
                == 0
            )
            m_inst.assert_called_once_with("booted", app_dir, timeout=480.0)

            assert (
                main(
                    [
                        "iphone",
                        "open-url",
                        "macos27",
                        "booted",
                        "x10x-dev://pulse",
                        "--timeout",
                        "90",
                    ]
                )
                == 0
            )
            m_url.assert_called_once_with("booted", "x10x-dev://pulse", timeout=90.0)

            assert main(["iphone", "displays", "macos27", "booted", "--timeout", "120"]) == 0
            m_disp.assert_called_once_with("booted", timeout=120.0)

            assert (
                main(
                    [
                        "iphone",
                        "display",
                        "macos27",
                        "booted",
                        "--posture",
                        "folded",
                        "--timeout",
                        "120",
                    ]
                )
                == 0
            )
            m_post.assert_called_once_with("booted", "folded", timeout=120.0)

            assert (
                main(
                    [
                        "iphone",
                        "display",
                        "macos27",
                        "booted",
                        "--display",
                        "cover",
                        "--power",
                        "on",
                        "--timeout",
                        "120",
                    ]
                )
                == 0
            )
            m_pow.assert_called_once_with("booted", "cover", True, timeout=120.0)

            assert main(["iphone", "open-ui", "macos27", "booted", "--timeout", "75"]) == 0
            m_ui.assert_called_once_with("booted", timeout=75.0)
            capsys.readouterr()


class TestWave6CliRegisterUnwedgeTunnelAndPosture:
    def test_cli_vm_register_and_persisted_identity_in_ssh_config(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        simbox_home = tmp_path / "simbox"
        reims_data = tmp_path / "reims_data"
        reims_cfg = tmp_path / "reims_cfg"
        reims_cfg.mkdir()
        vm_dir = reims_data / "vms" / "macos27"
        vm_dir.mkdir(parents=True)
        (vm_dir / "vm.toml").write_text(
            'name = "macos27"\nprofile = "vmapple-arm64"\n'
            "[network]\nenabled = true\nssh_port = 2222\n",
            encoding="utf-8",
        )
        key_path = tmp_path / "simbox_ed25519"
        key_path.write_text("dummy", encoding="utf-8")

        monkeypatch.setenv("SIMBOX_HOME", str(simbox_home))
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_data))
        monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", str(reims_cfg))

        rc = main(
            [
                "vm",
                "register",
                "macos27",
                "--identity",
                str(key_path),
                "--json",
            ]
        )
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is True
        assert payload["profile"] == "macos27-arm64"
        assert payload["ssh_identity"] == str(key_path)

        # Persisted identity is automatically picked up by `simbox iphone ssh-config`.
        assert main(["iphone", "ssh-config", "macos27"]) == 0
        stanza = capsys.readouterr().out
        assert f'IdentityFile "{key_path}"' in stanza

    def test_cli_iphone_unwedge_tunnel_and_posture_flags(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        from simbox.iphone import IphoneBridge, UnwedgeResult

        monkeypatch.setenv("SIMBOX_HOME", str(tmp_path / "simbox"))

        fake_unwedge = UnwedgeResult(
            target="booted",
            killed_pids=(1035,),
            killed_labels=("UIKitApplication:com.apple.Spotlight",),
            scanned=4,
        )
        with patch.object(IphoneBridge, "unwedge_launchers", return_value=fake_unwedge) as m_uw:
            assert (
                main(
                    [
                        "iphone",
                        "unwedge",
                        "macos27",
                        "booted",
                        "--min-age",
                        "20",
                        "--all-daemons",
                        "--timeout",
                        "45",
                        "--json",
                    ]
                )
                == 0
            )
        m_uw.assert_called_once_with(
            "booted",
            min_age_seconds=20,
            max_rss_kb=4096,
            include_daemons=True,
            timeout=45.0,
        )
        uw_json = json.loads(capsys.readouterr().out)
        assert uw_json["ok"] is True
        assert uw_json["killed_count"] == 1
        assert uw_json["killed_pids"] == [1035]

        # Dual-stack tunnel command rendering (JSON & --print-cmd & --ipv4-only)
        assert (
            main(
                [
                    "iphone",
                    "tunnel",
                    "macos27",
                    "--port-forward",
                    "8081",
                    "--port-forward",
                    "8000",
                    "--json",
                ]
            )
            == 0
        )
        tun_json = json.loads(capsys.readouterr().out)
        assert tun_json["ok"] is True
        assert tun_json["dual_stack"] is True
        assert "[::1]:8081:127.0.0.1:8081" in tun_json["argv"]
        assert "127.0.0.1:8000:127.0.0.1:8000" in tun_json["argv"]

        assert (
            main(
                [
                    "iphone",
                    "tunnel",
                    "macos27",
                    "--port-forward",
                    "8081",
                    "--ipv4-only",
                    "--print-cmd",
                ]
            )
            == 0
        )
        cmd_out = capsys.readouterr().out
        assert "127.0.0.1:8081:127.0.0.1:8081" in cmd_out
        assert "[::1]:8081" not in cmd_out

        # Posture flags & validation
        with patch.object(IphoneBridge, "set_posture", return_value="ok") as m_post:
            assert (
                main(
                    [
                        "iphone",
                        "display",
                        "macos27",
                        "iPhone Duo",
                        "--posture",
                        "folded",
                        "--no-wait-boot",
                        "--settle",
                        "0.5",
                    ]
                )
                == 0
            )
        m_post.assert_called_once_with(
            "iPhone Duo", "folded", wait_booted=False, settle_seconds=0.5
        )
        capsys.readouterr()

        # --no-wait-boot without --posture fails cleanly
        assert (
            main(
                [
                    "iphone",
                    "display",
                    "macos27",
                    "booted",
                    "--display",
                    "cover",
                    "--power",
                    "on",
                    "--no-wait-boot",
                    "--json",
                ]
            )
            == 1
        )
        err_json = json.loads(capsys.readouterr().out)
        assert err_json["ok"] is False
        assert "--posture" in err_json["error"]

        # --no-auto-unwedge forwarded on launch and open-url
        with (
            patch.object(IphoneBridge, "launch_app", return_value="123") as m_launch,
            patch.object(IphoneBridge, "open_url", return_value="ok") as m_url,
        ):
            assert (
                main(
                    [
                        "iphone",
                        "launch",
                        "macos27",
                        "booted",
                        "com.x10x.app",
                        "--no-auto-unwedge",
                    ]
                )
                == 0
            )
            assert (
                main(
                    [
                        "iphone",
                        "open-url",
                        "macos27",
                        "booted",
                        "https://example.com",
                        "--no-auto-unwedge",
                    ]
                )
                == 0
            )
        m_launch.assert_called_once_with("booted", "com.x10x.app", auto_unwedge=False)
        m_url.assert_called_once_with("booted", "https://example.com", auto_unwedge=False)
        capsys.readouterr()


class TestMultiPlatformNativeAndMacStandbyCli:
    def test_cli_vm_standby_bench_and_profiles_presets(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from simbox.vm import VmStandbyBenchmarkResult

        # profiles presets text + JSON
        assert main(["profiles", "presets"]) == 0
        txt = capsys.readouterr().out
        assert "macbook-pro-14" in txt and "mac-studio" in txt

        # vm standby-bench rejects SSH flags without --wait-ssh
        assert main(["vm", "standby-bench", "macos26", "--port", "2223", "--json"]) == 1
        err_json = json.loads(capsys.readouterr().out)
        assert err_json["ok"] is False and "--wait-ssh" in err_json["error"]

        fake_res = VmStandbyBenchmarkResult(
            vm_name="macos26",
            standby_ms=46.8,
            standby_cpu_pct=0.0,
            standby_rss_mib=8421.3,
            wake_action="resumed",
            wake_ms=316.3,
            ssh_ready_ms=310.7,
            pinned=True,
        )
        with patch("simbox.cli.VmManager.standby_wake_benchmark", return_value=fake_res) as m_sb:
            assert (
                main(
                    [
                        "vm",
                        "standby-bench",
                        "macos26",
                        "--wait-ssh",
                        "--settle",
                        "2.0",
                        "--json",
                    ]
                )
                == 0
            )
            sb_json = json.loads(capsys.readouterr().out)
            assert sb_json["ok"] is True
            assert sb_json["standby_cpu_pct"] == 0.0
            assert sb_json["wake_ms"] == 316.3
            assert m_sb.call_args.kwargs["settle_seconds"] == 2.0
            assert m_sb.call_args.kwargs["pin"] is True

            assert main(["vm", "standby-bench", "macos26", "--no-pin"]) == 0
            sb_txt = capsys.readouterr().out
            assert "macos26" in sb_txt and "0.00%" in sb_txt
            assert m_sb.call_args.kwargs["pin"] is False

    def test_cli_native_all_platforms_controls_and_runtime_delete(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from simbox.x86sim import (
            DarlingCliSummary,
            NativeDuoReadiness,
            NativeSimulatorClient,
            X86SimPair,
            X86SimRuntimeDeleteResult,
        )

        duo_ready = NativeDuoReadiness(
            v68_usdz_present=True,
            v68_usdz_path=tmp_path / "V68.usdz",
            runtime_build="24B91016s",
            runtime_installed=True,
            runtime_url="https://updates.cdn-apple.com/duo.aar",
            free_disk_gb=60.0,
            required_peak_gb=38.0,
            has_disk_headroom=True,
            ready_to_create=True,
            notes=(),
        )
        dev_ready = DarlingCliSummary(
            available=True,
            darling_bin=tmp_path / "darling",
            darling_usr_bin=tmp_path / "usr" / "bin",
            sample_tools=("plutil", "otool", "codesign"),
            swift_ready=False,
            xtool_ready=False,
            sdk_ready=False,
            xcresulttool_ready=False,
        )
        pair_item = X86SimPair(
            pair_id="671FBE19-A184-4A07-9C70-727103E1D30F",
            watch_name="watchu4",
            watch_udid="W1",
            phone_name="iphone18",
            phone_udid="P1",
            active=True,
            together=True,
        )
        del_ok = X86SimRuntimeDeleteResult(
            build="24S118",
            label="watchOS 27.2",
            dir_name="watchos-27.2-24S118-arm64",
            dry_run=False,
            deleted=True,
            runtime_bytes=1024**3,
            caches_bytes=0,
            devices=(),
            blocker=None,
        )
        del_blocked = X86SimRuntimeDeleteResult(
            build="24S118",
            label="watchOS 27.2",
            dir_name="watchos-27.2-24S118-arm64",
            dry_run=False,
            deleted=False,
            runtime_bytes=1024**3,
            caches_bytes=0,
            devices=({"name": "watchu4", "state": "running"},),
            blocker="watchu4 is running",
        )

        import contextlib

        patches = [
            patch.object(NativeSimulatorClient, "duo_readiness", return_value=duo_ready),
            patch.object(NativeSimulatorClient, "dev_status", return_value=dev_ready),
            patch.object(
                NativeSimulatorClient,
                "runtime_url",
                return_value="https://updates.cdn-apple.com/24K150.aar",
            ),
            patch.object(
                NativeSimulatorClient, "delete_runtime", side_effect=[del_ok, del_blocked]
            ),
            patch.object(
                NativeSimulatorClient,
                "screenshot_dual",
                return_value={
                    "device": "duo",
                    "captures": [
                        {"posture": "folded", "angle": 0.0, "path": str(tmp_path / "d-folded.png")},
                        {
                            "posture": "unfolded",
                            "angle": 180.0,
                            "path": str(tmp_path / "d-unfolded.png"),
                        },
                    ],
                },
            ),
            patch.object(
                NativeSimulatorClient,
                "fold",
                return_value={"device": "duo", "angle": 90.0, "posture": "half", "ms": 600},
            ),
            patch.object(
                NativeSimulatorClient,
                "pointer",
                return_value={"device": "ipad13", "action": "click", "output": ""},
            ),
            patch.object(
                NativeSimulatorClient,
                "trackpad",
                return_value={"device": "ipad13", "trackpad": "on", "output": ""},
            ),
            patch.object(
                NativeSimulatorClient,
                "rotate",
                return_value={"device": "ipad13", "direction": "left", "output": ""},
            ),
            patch.object(
                NativeSimulatorClient,
                "orientation",
                return_value={"device": "ipad13", "orientation": "landscapeLeft", "output": ""},
            ),
            patch.object(
                NativeSimulatorClient,
                "pair_devices",
                return_value={
                    "watch": "watchu4",
                    "phone": "iphone18",
                    "pair_id": pair_item.pair_id,
                },
            ),
            patch.object(NativeSimulatorClient, "list_pairs", return_value=[pair_item]),
            patch.object(
                NativeSimulatorClient,
                "activate_pair",
                return_value={"pair_id": pair_item.pair_id, "active": True},
            ),
            patch.object(
                NativeSimulatorClient,
                "set_pair_together",
                return_value={"pair_id": pair_item.pair_id, "together": False},
            ),
            patch.object(
                NativeSimulatorClient,
                "unpair_devices",
                return_value={"pair_id": pair_item.pair_id, "unpaired": True},
            ),
            patch.object(
                NativeSimulatorClient,
                "crown",
                return_value={"device": "watchu4", "delta": 6.0, "steps": 3, "output": ""},
            ),
            patch.object(
                NativeSimulatorClient,
                "gesture",
                return_value={"device": "watchu4", "gesture": "doubletap", "output": ""},
            ),
            patch.object(
                NativeSimulatorClient,
                "button",
                return_value={"device": "appletv4k", "button": "tv", "ms": None, "output": ""},
            ),
            patch.object(
                NativeSimulatorClient,
                "snapshot",
                return_value={"device": "ipad13", "elapsed_ms": 18.2, "snapshot": {"elements": []}},
            ),
            patch.object(
                NativeSimulatorClient,
                "tap",
                return_value={"device": "ipad13", "target": "@e1", "output": ""},
            ),
            patch.object(
                NativeSimulatorClient,
                "type_text",
                return_value={"device": "ipad13", "length": 5, "output": ""},
            ),
            patch.object(
                NativeSimulatorClient,
                "swipe",
                return_value={"device": "ipad13", "direction": "up", "output": ""},
            ),
            patch.object(
                NativeSimulatorClient,
                "biometric",
                return_value={
                    "device": "iphone18",
                    "action": "match",
                    "kind": "face",
                    "output": "",
                },
            ),
            patch.object(
                NativeSimulatorClient,
                "fidelity",
                return_value={"device": "iphone18", "mode": "fast", "output": ""},
            ),
            patch.object(
                NativeSimulatorClient,
                "open_hub",
                return_value={"target": "hub", "output": ""},
            ),
            patch.object(
                NativeSimulatorClient,
                "serve",
                return_value={"action": "status", "output": "stopped"},
            ),
        ]

        with contextlib.ExitStack() as stack:
            for ctx in patches:
                stack.enter_context(ctx)
            m_create = stack.enter_context(
                patch.object(
                    NativeSimulatorClient,
                    "create_device",
                    return_value={
                        "name": "watchu4",
                        "model": "Apple Watch Ultra 4 (49mm)",
                        "path": "/p",
                    },
                )
            )
            assert main(["native", "duo-status", "--json"]) == 0
            assert json.loads(capsys.readouterr().out)["ready_to_create"] is True

            assert main(["native", "dev-status", "--json"]) == 0
            assert json.loads(capsys.readouterr().out)["ok"] is True

            assert main(["native", "runtime", "url", "24K150", "--json"]) == 0
            assert "24K150.aar" in json.loads(capsys.readouterr().out)["url"]

            assert main(["native", "runtime", "delete", "24S118", "--all", "--yes", "--json"]) == 0
            assert json.loads(capsys.readouterr().out)["deleted"] is True

            # Blocker returns exit code 1 with ok=False
            assert main(["native", "runtime", "delete", "24S118", "--yes", "--json"]) == 1
            assert json.loads(capsys.readouterr().out)["ok"] is False

            assert main(["native", "create", "watchu4", "--preset", "watch-ultra-4", "--json"]) == 0
            capsys.readouterr()
            assert m_create.call_args.kwargs["strict_preset"] is True

            assert (
                main(
                    [
                        "native",
                        "screenshot",
                        "duo",
                        "--out",
                        str(tmp_path / "d.png"),
                        "--dual",
                        "--json",
                    ]
                )
                == 0
            )
            assert len(json.loads(capsys.readouterr().out)["captures"]) == 2

            assert main(["native", "fold", "duo", "--posture", "half", "--json"]) == 0
            assert json.loads(capsys.readouterr().out)["angle"] == 90.0

            assert main(["native", "pointer", "ipad13", "click", "--json"]) == 0
            assert main(["native", "trackpad", "ipad13", "on", "--json"]) == 0
            assert main(["native", "rotate", "ipad13", "left", "--json"]) == 0
            assert main(["native", "orientation", "ipad13", "--json"]) == 0
            assert main(["native", "pair", "watchu4", "iphone18", "--json"]) == 0
            assert main(["native", "pairs", "--json"]) == 0
            assert main(["native", "pairs", "--activate", pair_item.pair_id, "--json"]) == 0
            assert (
                main(["native", "pairs", "--set-together", pair_item.pair_id, "off", "--json"]) == 0
            )
            assert main(["native", "unpair", pair_item.pair_id, "--json"]) == 0
            assert main(["native", "crown", "watchu4", "6", "--steps", "3", "--json"]) == 0
            assert main(["native", "gesture", "watchu4", "doubletap", "--json"]) == 0
            assert main(["native", "button", "appletv4k", "tv", "--json"]) == 0
            assert main(["native", "snapshot", "ipad13", "--compact", "--json"]) == 0
            assert main(["native", "tap", "ipad13", "@e1", "--json"]) == 0
            assert main(["native", "type", "ipad13", "hello", "--json"]) == 0
            assert main(["native", "swipe", "ipad13", "up", "--json"]) == 0
            assert (
                main(["native", "biometric", "iphone18", "match", "--kind", "face", "--json"]) == 0
            )
            assert main(["native", "fidelity", "iphone18", "fast", "--json"]) == 0
            assert main(["native", "open", "--json"]) == 0
            assert main(["native", "open", "iphone18", "--viewer", "native", "--json"]) == 0
            assert main(["native", "window", "iphone18", "--json"]) == 0
            assert main(["native", "serve", "status", "--json"]) == 0
            capsys.readouterr()

            # Conflicting pair flags rejected cleanly
            assert (
                main(
                    [
                        "native",
                        "pairs",
                        "--activate",
                        pair_item.pair_id,
                        "--set-together",
                        pair_item.pair_id,
                        "on",
                        "--json",
                    ]
                )
                == 1
            )
            assert json.loads(capsys.readouterr().out)["ok"] is False

            # Conflicting screenshot/snapshot/serve flags rejected cleanly
            for bad_argv in (
                [
                    "native",
                    "screenshot",
                    "duo",
                    "--out",
                    str(tmp_path / "s.png"),
                    "--settle",
                    "2",
                    "--json",
                ],
                ["native", "snapshot", "ipad13", "--text", "--compact", "--json"],
                ["native", "snapshot", "ipad13", "--text", "--json"],
                ["native", "serve", "start", "--foreground", "--json"],
            ):
                assert main(bad_argv) == 1
                assert json.loads(capsys.readouterr().out)["ok"] is False

        # duo-status / dev-status exit 1 when not ready/available
        not_ready_duo = NativeDuoReadiness(
            v68_usdz_present=False,
            v68_usdz_path=tmp_path / "V68.usdz",
            runtime_build="24B91016s",
            runtime_installed=False,
            runtime_url=None,
            free_disk_gb=10.0,
            required_peak_gb=38.0,
            has_disk_headroom=False,
            ready_to_create=False,
            notes=(),
        )
        not_ready_dev = DarlingCliSummary(
            available=False,
            darling_bin=None,
            darling_usr_bin=None,
            sample_tools=(),
            swift_ready=False,
            xtool_ready=False,
            sdk_ready=False,
            xcresulttool_ready=False,
        )
        with (
            patch.object(NativeSimulatorClient, "duo_readiness", return_value=not_ready_duo),
            patch.object(NativeSimulatorClient, "dev_status", return_value=not_ready_dev),
            patch.object(
                NativeSimulatorClient,
                "snapshot",
                return_value={"device": "ipad13", "data": {"elements": [{"id": "e1"}]}},
            ),
        ):
            assert main(["native", "duo-status", "--json"]) == 1
            assert json.loads(capsys.readouterr().out)["ok"] is False
            assert main(["native", "dev-status", "--json"]) == 1
            assert json.loads(capsys.readouterr().out)["ok"] is False

            # snapshot --compact emits single-line JSON both with and without --json
            for argv in (
                ["native", "snapshot", "ipad13", "--compact"],
                ["native", "snapshot", "ipad13", "--compact", "--json"],
            ):
                assert main(argv) == 0
                raw_out = capsys.readouterr().out.strip()
                assert "\n" not in raw_out
                parsed = json.loads(raw_out)
                assert parsed["ok"] is True and parsed["device"] == "ipad13"


@pytest.mark.parametrize("mode", ["--release", "--profile"])
def test_flutter_build_rejects_unsupported_modes(
    mode: str, capsys: pytest.CaptureFixture[str]
) -> None:
    args = ["dev", "flutter", "build", ".", "--simulator", mode]
    with patch("simbox.cli.NativeTurboClient") as client:
        assert main([*args, "--json"]) == 2
        captured = capsys.readouterr()
        assert not captured.err
        result = json.loads(captured.out)
        assert result["type"] == "UsageError"
        assert result["ok"] is False
        assert mode in result["error"]
        assert "debug (JIT)" in result["error"]
        assert "physical iPhone" in result["error"]
        with pytest.raises(SystemExit) as exc:
            main(args)
        assert exc.value.code == 2
        assert result["error"] in capsys.readouterr().err
        client.assert_not_called()


def test_cli_dev_extended_subcommands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    calls: list[tuple[str, tuple[object, ...], dict[str, object]]] = []

    class StubDevTurbo:
        def __init__(self, **_kw: object) -> None:
            pass

        def dev_setup(self, *a: object, **kw: object) -> str:
            calls.append(("dev_setup", a, kw))
            return "setup ok"

        def dev_device_deploy(self, *a: object, **kw: object) -> str:
            calls.append(("dev_device_deploy", a, kw))
            return "deployed"

        def dev_device_symbolicate(self, *a: object, **kw: object) -> str:
            calls.append(("dev_device_symbolicate", a, kw))
            return "symbolicated"

        def dev_device_tailnet_pair(self, *a: object, **kw: object) -> str:
            calls.append(("dev_device_tailnet_pair", a, kw))
            return "paired"

        def dev_device_tailnet(self, *a: object, **kw: object) -> str:
            calls.append(("dev_device_tailnet", a, kw))
            return "RSD fd7a::1 49152"

        def dev_device_lldb_shadow(self, *a: object, **kw: object) -> str:
            calls.append(("dev_device_lldb_shadow", a, kw))
            return "/opt/lldb /opt/sdk"

        def dev_flutter_build(self, *a: object, **kw: object) -> str:
            calls.append(("dev_flutter_build", a, kw))
            return "build/ios-linux-sim/Runner.app"

        def dev_flutter_ship(self, *a: object, **kw: object) -> str:
            calls.append(("dev_flutter_ship", a, kw))
            return "build/ios-linux/Runner-store.ipa"

        def dev_pod(self, *a: object, **kw: object) -> str:
            calls.append(("dev_pod", a, kw))
            return "Pod installation complete"

        def dev_nosdk(self, *a: object, **kw: object) -> str:
            calls.append(("dev_nosdk", a, kw))
            return "built"

        def dev_auth(self, *a: object, **kw: object) -> str:
            calls.append(("dev_auth", a, kw))
            return "authenticated"

        def dev_env(self) -> str:
            calls.append(("dev_env", (), {}))
            return "export PATH='/opt/swift/bin'\n"

        def dev_projects(self) -> dict[str, object]:
            calls.append(("dev_projects", (), {}))
            return {"schema": 1, "projects": [{"name": "Demo", "path": "/tmp/Demo", "kind": "spm"}]}

    monkeypatch.setattr("simbox.cli.NativeTurboClient", StubDevTurbo)

    proj = tmp_path / "App"
    ipa = tmp_path / "App.ipa"
    rep = tmp_path / "crash.ips"
    macho = tmp_path / "AppBin"

    # dev setup --mode no-xcode --ipsw --device
    assert (
        main(
            [
                "dev",
                "setup",
                "toolchain",
                "--mode",
                "no-xcode",
                "--ipsw",
                "24B8117",
                "--device",
                "iPhone18,2",
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert calls[-1][0] == "dev_setup"
    assert calls[-1][2]["ipsw"] == "24B8117"
    assert calls[-1][2]["device_model"] == "iPhone18,2"

    assert main(["dev", "setup", "metal", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert calls[-1][0] == "dev_setup"
    assert calls[-1][1][0] == "metal"

    # dev device deploy (USB LLDB interactive vs --json, RSD, tailnet)
    assert main(["dev", "device", "deploy", str(proj), "--lldb", "--sudo"]) == 0
    capsys.readouterr()
    assert calls[-1][2]["interactive"] is True
    assert calls[-1][2]["use_sudo"] is True

    assert (
        main(
            [
                "dev",
                "device",
                "deploy",
                "--rsd",
                "fd7a::1",
                "49152",
                str(ipa),
                "--console",
                "25",
                "--symbolicate",
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert calls[-1][2]["rsd"] == ("fd7a::1", 49152, ipa)
    assert calls[-1][2]["console"] == 25
    assert calls[-1][2]["symbolicate"] is True

    # Invalid or oversized --rsd port rejected cleanly in JSON mode (no raw ValueError)
    for bad_port in ("notaport", "9" * 5000):
        assert (
            main(["dev", "device", "deploy", "--rsd", "fd7a::1", bad_port, str(ipa), "--json"]) == 1
        )
        err = json.loads(capsys.readouterr().out)
        assert err["ok"] is False and err["type"] == "HostCheckError"

    # dev device symbolicate / tailnet-pair / tailnet / lldb-shadow
    assert main(["dev", "device", "symbolicate", str(rep), "--binary", str(macho), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["action"] == "symbolicate"

    assert main(["dev", "device", "tailnet-pair", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["action"] == "tailnet-pair"
    assert calls[-1][2]["interactive"] is False

    assert (
        main(
            [
                "dev",
                "device",
                "tailnet",
                "iphone.ts.net",
                "--port",
                "49152",
                "--hold",
                "60",
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["host"] == "iphone.ts.net"

    assert main(["dev", "device", "lldb-shadow", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["action"] == "lldb-shadow"

    # dev flutter build / ship
    assert (
        main(
            [
                "dev",
                "flutter",
                "build",
                str(proj),
                "--simulator",
                "--define",
                "ENV=dev",
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["action"] == "build"
    assert calls[-1][2]["dart_defines"] == ["ENV=dev"]

    assert main(["dev", "flutter", "ship", str(proj), "--upload", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["action"] == "ship"

    # dev pod (with and without leading --)
    assert main(["dev", "pod", "--dir", str(proj), "--json", "--", "install", "--repo-update"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert calls[-1][1] == (["install", "--repo-update"],)
    assert calls[-1][2]["project_dir"] == proj

    # dev nosdk
    assert (
        main(["dev", "nosdk", "--json", "swiftui-build", "--", "-Onone", "-o", "/tmp/a", "A.swift"])
        == 0
    )
    assert json.loads(capsys.readouterr().out)["command"] == "swiftui-build"
    assert calls[-1][1] == ("swiftui-build", ["-Onone", "-o", "/tmp/a", "A.swift"])

    # dev auth (interactive when no --json, captured when --json)
    assert main(["dev", "auth"]) == 0
    capsys.readouterr()
    assert calls[-1][2]["interactive"] is True
    assert main(["dev", "auth", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert calls[-1][2]["interactive"] is False

    # dev env (raw shell output vs parsed JSON)
    assert main(["dev", "env"]) == 0
    assert capsys.readouterr().out.strip() == "export PATH='/opt/swift/bin'"
    assert main(["dev", "env", "--json"]) == 0
    env_doc = json.loads(capsys.readouterr().out)
    assert env_doc["ok"] is True and env_doc["env"] == {"PATH": "/opt/swift/bin"}

    # dev projects (human formatted vs JSON)
    assert main(["dev", "projects"]) == 0
    proj_text = capsys.readouterr().out
    assert "Demo" in proj_text and "/tmp/Demo" in proj_text
    assert main(["dev", "projects", "--json"]) == 0
    proj_json = json.loads(capsys.readouterr().out)
    assert proj_json["ok"] is True and proj_json["schema"] == 1

    # Interrupted interactive deploy exits with POSIX SIGINT status (130), never 0
    monkeypatch.setattr(
        StubDevTurbo,
        "dev_device_deploy",
        lambda self, *a, **kw: (_ for _ in ()).throw(KeyboardInterrupt()),
    )
    assert main(["dev", "device", "deploy", str(proj), "--lldb"]) == 130
