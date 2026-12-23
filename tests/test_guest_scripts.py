from __future__ import annotations

import contextlib
import importlib.resources
import json
import os
import shlex
import signal
import subprocess
import time
from pathlib import Path

import pytest
from _iphone_helpers import (
    SAMPLE_UDID,
    _bash_compat32_argv,
    _bash_executable,
    _bash_supports_compat32,
    _controlled_bash_env,
    _write_python3_wrapper,
)

from simbox.errors import IphoneBridgeError
from simbox.iphone import (
    _ENV_AND_DEVICES_PROBE_CMD,
    _ENV_PROBE_CMD,
    SshConfig,
    parse_guest_environment,
    parse_guest_environment_and_devices,
    render_ssh_config_entry,
)


class TestSshConfigRenderAndGuestScripts:
    def test_render_ssh_config_entry(self, tmp_path: Path) -> None:
        cfg = SshConfig(
            host="127.0.0.1",
            port=2222,
            user="simbox",
            identity_file=tmp_path / "id_ed25519",
            known_hosts_file=tmp_path / "known_hosts",
        )
        stanza = render_ssh_config_entry("ios27", cfg)
        assert "Host simbox-ios27" in stanza
        assert "HostName 127.0.0.1" in stanza
        assert "Port 2222" in stanza
        assert "User simbox" in stanza
        assert "IdentitiesOnly yes" in stanza
        assert f'    UserKnownHostsFile "{tmp_path / "known_hosts"}"' in stanza
        assert f'    IdentityFile "{tmp_path / "id_ed25519"}"' in stanza
        assert "RemoteForward 127.0.0.1:8081 127.0.0.1:8081" in stanza
        assert "RemoteForward [::1]:8081 127.0.0.1:8081" in stanza
        assert "LocalForward 8081" in stanza

    @pytest.mark.parametrize("script_name", ["debloat-macos.sh", "bootstrap-simulator.sh"])
    def test_packaged_guest_scripts_executable_and_valid_bash_syntax(
        self, script_name: str
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath(script_name)
        with importlib.resources.as_file(resource) as script_path:
            assert script_path.is_file(), f"Missing packaged guest script: {script_name}"
            assert os.access(script_path, os.X_OK), f"Guest script not executable: {script_path}"
            proc = subprocess.run(
                [_bash_executable(), "-n", str(script_path)],
                capture_output=True,
                text=True,
                env=_controlled_bash_env(),
                timeout=15,
                check=False,
            )
            assert proc.returncode == 0, f"bash -n failed for {script_name}: {proc.stderr}"

    def test_bootstrap_script_compat32_with_failing_python3_stub_escapes_json(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("bootstrap-simulator.sh")
        bin_dir = tmp_path / "stub_bin"
        bin_dir.mkdir()

        # Simulate Apple's /usr/bin/python3 xcselect stub that exists on PATH but exits 1.
        py_stub = bin_dir / "python3"
        py_stub.write_text("#!/bin/sh\necho 'xcrun: error: no CLT' >&2\nexit 1\n", encoding="utf-8")
        py_stub.chmod(0o755)

        sw_stub = bin_dir / "sw_vers"
        sw_stub.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = "-productVersion" ]; then\n'
            '  printf "%s" \'27.2\\"a\'\n'
            '  printf "\\tb\\rc\\nd"\n'
            "else\n"
            "  printf '26B131'\n"
            "fi\n",
            encoding="utf-8",
        )
        sw_stub.chmod(0o755)

        for name in ("xcode-select", "xcodebuild", "xcrun"):
            stub = bin_dir / name
            stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            stub.chmod(0o755)

        env = _controlled_bash_env(bin_dir)
        with importlib.resources.as_file(resource) as script_path:
            proc = subprocess.run(
                _bash_compat32_argv(
                    "-c",
                    'script="$1" && shift && source "$script"',
                    "_",
                    str(script_path),
                ),
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
        assert proc.returncode == 0, proc.stderr
        parsed = json.loads(proc.stdout)
        assert parsed["macos_version"] == '27.2\\"a\tb\rc\nd'
        assert parsed["macos_build"] == "26B131"
        assert parsed["simctl_available"] is False
        assert parsed["runtimes"] == []
        assert parsed["simulator"] is None
        assert parsed["xcode_path"] is None
        assert parsed["xcode_version"] is None

    @pytest.mark.parametrize(("override", "expected"), [(None, 360), ("450", 450), ("601", 360)])
    def test_bootstrap_script_python_path_uses_supported_device_types_and_single_runtime_call(
        self, tmp_path: Path, override: str | None, expected: int
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("bootstrap-simulator.sh")
        bin_dir = tmp_path / "py_bin"
        bin_dir.mkdir()
        _write_python3_wrapper(bin_dir)
        call_log = tmp_path / "xcrun_calls.log"

        sw_stub = bin_dir / "sw_vers"
        sw_stub.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = "-productVersion" ]; then echo "27.2.1"; else echo "26B131"; fi\n',
            encoding="utf-8",
        )
        sw_stub.chmod(0o755)

        xs_stub = bin_dir / "xcode-select"
        xs_stub.write_text("#!/bin/sh\necho /Applications/Xcode.app/Contents/Developer\n")
        xs_stub.chmod(0o755)

        xb_stub = bin_dir / "xcodebuild"
        xb_stub.write_text("#!/bin/sh\necho 'Xcode 18.0'\n")
        xb_stub.chmod(0o755)

        xcrun_stub = bin_dir / "xcrun"
        xcrun_stub.write_text(
            "#!/bin/sh\n"
            f'echo "$*" >> "{call_log}"\n'
            'if [ "$2" = "list" ] && [ "$3" = "runtimes" ]; then\n'
            '  cat <<"EOF"\n'
            '{"runtimes":[{"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-27-2",'
            '"name":"iOS 27.2","version":"27.2","isAvailable":true,'
            '"supportedDeviceTypes":[{"identifier":"com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro",'
            '"name":"iPhone 17 Pro"}]}]}\n'
            "EOF\n"
            "  exit 0\n"
            "fi\n"
            'if [ "$2" = "list" ] && [ "$3" = "devices" ]; then\n'
            "  echo '{\"devices\":{}}'\n"
            "  exit 0\n"
            "fi\n"
            'if [ "$2" = "create" ]; then\n'
            f'  echo "{SAMPLE_UDID}"\n'
            "  exit 0\n"
            "fi\n"
            'if [ "$2" = "boot" ]; then\n'
            "  exit 0\n"
            "fi\n"
            'if [ "$2" = "bootstatus" ]; then\n'
            "  exit 0\n"
            "fi\n"
            "exit 1\n",
            encoding="utf-8",
        )
        xcrun_stub.chmod(0o755)

        env = _controlled_bash_env(bin_dir)
        # Record the actual subprocess deadline without waiting for a cold boot.
        deadline = tmp_path / "bootstatus-timeout"
        (bin_dir / "sitecustomize.py").write_text(
            "import subprocess, pathlib\n"
            "run = subprocess.run\n"
            "def record(argv, **kwargs):\n"
            "    if 'bootstatus' in argv:\n"
            f"        pathlib.Path({str(deadline)!r}).write_text(str(kwargs['timeout']))\n"
            "    return run(argv, **kwargs)\n"
            "subprocess.run = record\n"
        )
        env["PYTHONPATH"] = str(bin_dir)
        if override is not None:
            env["SIMBOX_BOOTSTATUS_TIMEOUT"] = override
        with importlib.resources.as_file(resource) as script_path:
            proc = subprocess.run(
                [_bash_executable(), str(script_path), "--boot"],
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
        assert proc.returncode == 0, proc.stderr
        assert float(deadline.read_text()) == expected
        parsed = json.loads(proc.stdout)
        assert parsed["simctl_available"] is True
        assert parsed["runtimes"] == ["iOS 27.2"]
        assert parsed["simulator"]["udid"] == SAMPLE_UDID
        assert parsed["simulator"]["runtime"] == "com.apple.CoreSimulator.SimRuntime.iOS-27-2"
        assert parsed["simulator"]["created"] is True
        assert parsed["simulator"]["booted"] is True
        assert parsed["simulator"]["boot_status"] == "booted"

        calls = call_log.read_text(encoding="utf-8").splitlines()
        # list runtimes called once; devicetypes skipped because supportedDeviceTypes matched.
        assert calls.count("simctl list runtimes --json") == 1
        assert not any("devicetypes" in c for c in calls)
        assert any("iPhone-17-Pro" in c for c in calls)
        assert f"simctl bootstatus {SAMPLE_UDID} -b" in calls

    def test_bootstrap_script_strict_supported_device_types_does_not_create_incompatible_iphone(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("bootstrap-simulator.sh")
        bin_dir = tmp_path / "strict_bin"
        bin_dir.mkdir()
        _write_python3_wrapper(bin_dir)
        call_log = tmp_path / "strict_calls.log"

        for name in ("sw_vers", "xcode-select", "xcodebuild"):
            stub = bin_dir / name
            stub.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            stub.chmod(0o755)

        xcrun_stub = bin_dir / "xcrun"
        xcrun_stub.write_text(
            "#!/bin/sh\n"
            f'echo "$*" >> "{call_log}"\n'
            'if [ "$2" = "list" ] && [ "$3" = "runtimes" ]; then\n'
            '  cat <<"EOF"\n'
            '{"runtimes":[{"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-27-2",'
            '"name":"iOS 27.2","version":"27.2","isAvailable":true,'
            '"supportedDeviceTypes":[{"identifier":"com.apple.CoreSimulator.SimDeviceType.iPad-Pro",'
            '"name":"iPad Pro"}]}]}\n'
            "EOF\n"
            "  exit 0\n"
            "fi\n"
            'if [ "$2" = "list" ] && [ "$3" = "devices" ]; then\n'
            "  echo '{\"devices\":{}}'\n"
            "  exit 0\n"
            "fi\n"
            'if [ "$2" = "list" ] && [ "$3" = "devicetypes" ]; then\n'
            '  cat <<"EOF"\n'
            '{"devicetypes":[{"identifier":"com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro",'
            '"name":"iPhone 17 Pro"}]}\n'
            "EOF\n"
            "  exit 0\n"
            "fi\n"
            "exit 1\n",
            encoding="utf-8",
        )
        xcrun_stub.chmod(0o755)

        with importlib.resources.as_file(resource) as script_path:
            proc = subprocess.run(
                [_bash_executable(), str(script_path), "--boot"],
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                timeout=15,
                check=False,
            )
        assert proc.returncode == 0, proc.stderr
        parsed = json.loads(proc.stdout)
        assert parsed["simulator"]["udid"] is None
        assert parsed["simulator"]["created"] is False
        assert parsed["simulator"]["booted"] is False
        assert parsed["simulator"]["boot_status"] == "no_supported_iphone_devicetype"

        calls = call_log.read_text(encoding="utf-8").splitlines()
        assert not any("devicetypes" in c for c in calls)
        assert not any("create " in c for c in calls)

    def test_bootstrap_script_reuses_existing_simulator_actual_runtime(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("bootstrap-simulator.sh")
        bin_dir = tmp_path / "reuse_bin"
        bin_dir.mkdir()
        _write_python3_wrapper(bin_dir)
        call_log = tmp_path / "reuse_calls.log"

        for name in ("sw_vers", "xcode-select", "xcodebuild"):
            stub = bin_dir / name
            stub.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            stub.chmod(0o755)

        xcrun_stub = bin_dir / "xcrun"
        xcrun_stub.write_text(
            "#!/bin/sh\n"
            f'echo "$*" >> "{call_log}"\n'
            'if [ "$2" = "list" ] && [ "$3" = "runtimes" ]; then\n'
            '  cat <<"EOF"\n'
            '{"runtimes":['
            '{"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-27-2",'
            '"name":"iOS 27.2","version":"27.2","isAvailable":true},'
            '{"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-26-4",'
            '"name":"iOS 26.4","version":"26.4","isAvailable":true}'
            "]}\n"
            "EOF\n"
            "  exit 0\n"
            "fi\n"
            'if [ "$2" = "list" ] && [ "$3" = "devices" ]; then\n'
            '  cat <<"EOF"\n'
            '{"devices":{"com.apple.CoreSimulator.SimRuntime.iOS-26-4":['
            f'{{"udid":"{SAMPLE_UDID}","name":"simbox-iphone","state":"Booted","isAvailable":true}}'
            "]}}\n"
            "EOF\n"
            "  exit 0\n"
            "fi\n"
            'if [ "$2" = "bootstatus" ]; then\n'
            "  exit 0\n"
            "fi\n"
            "exit 1\n",
            encoding="utf-8",
        )
        xcrun_stub.chmod(0o755)

        with importlib.resources.as_file(resource) as script_path:
            proc = subprocess.run(
                [_bash_executable(), str(script_path), "--boot"],
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                timeout=15,
                check=False,
            )
        assert proc.returncode == 0, proc.stderr
        parsed = json.loads(proc.stdout)
        assert parsed["simulator"]["udid"] == SAMPLE_UDID
        # Report reused simulator's actual runtime (iOS-26-4), NOT newest selected (iOS-27-2).
        assert parsed["simulator"]["runtime"] == "com.apple.CoreSimulator.SimRuntime.iOS-26-4"
        assert parsed["simulator"]["created"] is False
        assert parsed["simulator"]["booted"] is True
        assert parsed["simulator"]["boot_status"] == "already_booted"
        calls = call_log.read_text(encoding="utf-8").splitlines()
        assert not any("create " in c for c in calls)
        assert f"simctl bootstatus {SAMPLE_UDID} -b" in calls

    def test_app_bundle_rejects_escape_and_reenter_and_symlink_loop_and_normalizes_0555(
        self, tmp_path: Path
    ) -> None:
        import tarfile as _tarfile

        from simbox.iphone import _validate_app_bundle_tree, _write_app_bundle_tar_stream

        # 1. Escape-and-reenter chain: Sub/hop -> .., Sub/sneaky -> hop/../Reenter.app/Info.plist
        reenter = tmp_path / "Reenter.app"
        (reenter / "Sub").mkdir(parents=True)
        (reenter / "Info.plist").write_text("<plist/>", encoding="utf-8")
        os.symlink("..", reenter / "Sub" / "hop")
        os.symlink("hop/../Reenter.app/Info.plist", reenter / "Sub" / "sneaky")
        with pytest.raises(IphoneBridgeError, match="escapes bundle root"):
            _validate_app_bundle_tree(reenter)

        # 2. Direct symlink loop: a -> b, b -> a
        loop_app = tmp_path / "Loop.app"
        loop_app.mkdir()
        os.symlink("b", loop_app / "a")
        os.symlink("a", loop_app / "b")
        with pytest.raises(IphoneBridgeError, match="Symlink loop"):
            _validate_app_bundle_tree(loop_app)

        # 3. Read-only 0o555 dir inside bundle gets normalized to owner-writable (| 0o700)
        ro_app = tmp_path / "ReadOnly.app"
        sub = ro_app / "Resources"
        sub.mkdir(parents=True)
        (sub / "data.txt").write_text("hi", encoding="utf-8")
        sub.chmod(0o555)
        tar_out = tmp_path / "ro.tar"
        try:
            with tar_out.open("wb") as out:
                _write_app_bundle_tar_stream(ro_app, out)
            with _tarfile.open(tar_out, "r") as tf:
                res_member = tf.getmember("app.app/Resources")
                assert (res_member.mode & 0o700) == 0o700
                assert (res_member.mode & ~0o777) == 0
        finally:
            sub.chmod(0o755)

    def test_bootstrap_script_respects_explicit_empty_supported_device_types(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("bootstrap-simulator.sh")
        bin_dir = tmp_path / "empty_dt_bin"
        bin_dir.mkdir()
        _write_python3_wrapper(bin_dir)
        call_log = tmp_path / "empty_dt_calls.log"

        for name in ("sw_vers", "xcode-select", "xcodebuild"):
            stub = bin_dir / name
            stub.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            stub.chmod(0o755)

        xcrun_stub = bin_dir / "xcrun"
        xcrun_stub.write_text(
            "#!/bin/sh\n"
            f'echo "$*" >> "{call_log}"\n'
            'if [ "$2" = "list" ] && [ "$3" = "runtimes" ]; then\n'
            '  cat <<"EOF"\n'
            '{"runtimes":[{"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-27-2",'
            '"name":"iOS 27.2","version":"27.2","isAvailable":true,'
            '"supportedDeviceTypes":[]}]}\n'
            "EOF\n"
            "  exit 0\n"
            "fi\n"
            'if [ "$2" = "list" ] && [ "$3" = "devices" ]; then\n'
            "  echo '{\"devices\":{}}'\n"
            "  exit 0\n"
            "fi\n"
            "exit 1\n",
            encoding="utf-8",
        )
        xcrun_stub.chmod(0o755)

        with importlib.resources.as_file(resource) as script_path:
            proc = subprocess.run(
                [_bash_executable(), str(script_path)],
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                timeout=15,
                check=False,
            )
        assert proc.returncode == 0, proc.stderr
        parsed = json.loads(proc.stdout)
        assert parsed["simulator"]["udid"] is None
        assert parsed["simulator"]["boot_status"] == "no_supported_iphone_devicetype"
        calls = call_log.read_text(encoding="utf-8").splitlines()
        assert not any("devicetypes" in c for c in calls)


class TestCompoundProbeFastXcodeAndDebloat:
    def test_env_and_devices_probe_uses_no_tmp_and_parses_both(self) -> None:
        assert "/tmp/" not in _ENV_AND_DEVICES_PROBE_CMD
        sample = (
            "MACOS_VERSION=27.2.1\n"
            "MACOS_BUILD=26B131\n"
            "ARCH=arm64\n"
            "XCODE_VERSION=Xcode 18.2\n"
            "SIMCTL_AVAILABLE=1\n"
            "SIMCTL_JSON_BEGIN\n"
            + json.dumps(
                {
                    "runtimes": [{"name": "iOS 27.2", "isAvailable": True}],
                    "devices": {
                        "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                            {
                                "udid": SAMPLE_UDID,
                                "name": "iPhone Duo",
                                "state": "Booted",
                                "isAvailable": True,
                            }
                        ]
                    },
                }
            )
            + "\nSIMCTL_JSON_END\n"
        )
        env, devices = parse_guest_environment_and_devices(sample)
        assert env.macos_version == "27.2.1"
        assert env.xcode_version == "Xcode 18.2"
        assert env.simctl_available is True
        assert env.runtimes == ["iOS 27.2"]
        assert len(devices) == 1
        assert devices[0].udid == SAMPLE_UDID
        assert devices[0].name == "iPhone Duo"

        no_simctl = "MACOS_VERSION=27.2\nARCH=arm64\nSIMCTL_AVAILABLE=0\n"
        env2, devices2 = parse_guest_environment_and_devices(no_simctl)
        assert env2.simctl_available is False
        assert env2.runtimes == []
        assert devices2 == []

    def test_fast_xcode_version_probe_avoids_xcodebuild_and_falls_back(
        self, tmp_path: Path
    ) -> None:
        bin_dir = tmp_path / "fast_bin"
        bin_dir.mkdir()
        xcode_dev = tmp_path / "Xcode.app" / "Contents" / "Developer"
        xcode_dev.mkdir(parents=True)
        xcode_plist = tmp_path / "Xcode.app" / "Contents" / "Info.plist"
        xcode_plist.write_text("<plist/>", encoding="utf-8")
        xb_called = tmp_path / "xb_called"

        (bin_dir / "sw_vers").write_text("#!/bin/sh\necho 27.2\n", encoding="utf-8")
        (bin_dir / "sw_vers").chmod(0o755)
        (bin_dir / "xcode-select").write_text(
            f"#!/bin/sh\necho {shlex.quote(str(xcode_dev))}\n", encoding="utf-8"
        )
        (bin_dir / "xcode-select").chmod(0o755)
        (bin_dir / "defaults").write_text(
            "#!/bin/sh\n"
            'if [ "$3" = "CFBundleIdentifier" ]; then echo "com.apple.dt.Xcode"; '
            'elif [ "$3" = "CFBundleShortVersionString" ]; then echo "27.2"; fi\n',
            encoding="utf-8",
        )
        (bin_dir / "defaults").chmod(0o755)
        (bin_dir / "xcodebuild").write_text(
            f"#!/bin/sh\ntouch {shlex.quote(str(xb_called))}\necho 'Xcode 99.0'\n",
            encoding="utf-8",
        )
        (bin_dir / "xcodebuild").chmod(0o755)
        (bin_dir / "xcrun").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (bin_dir / "xcrun").chmod(0o755)

        proc = subprocess.run(
            _bash_compat32_argv("-c", _ENV_PROBE_CMD),
            capture_output=True,
            text=True,
            env=_controlled_bash_env(bin_dir),
            timeout=15,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        env = parse_guest_environment(proc.stdout)
        assert env.xcode_version == "Xcode 27.2"
        assert not xb_called.exists()

        # Wrong bundle ID (e.g. CommandLineTools) falls back to xcodebuild.
        (bin_dir / "defaults").write_text('#!/bin/sh\necho "com.apple.other"\n', encoding="utf-8")
        (bin_dir / "defaults").chmod(0o755)
        proc2 = subprocess.run(
            _bash_compat32_argv("-c", _ENV_PROBE_CMD),
            capture_output=True,
            text=True,
            env=_controlled_bash_env(bin_dir),
            timeout=15,
            check=False,
        )
        assert proc2.returncode == 0, proc2.stderr
        env2 = parse_guest_environment(proc2.stdout)
        assert env2.xcode_version == "Xcode 99.0"
        assert xb_called.exists()

    def test_fast_xcode_probe_handles_spaces_clt_only_and_bootstrap_script(
        self, tmp_path: Path
    ) -> None:
        # (a) Spaces in XDP (/Applications/Xcode 27 beta.app/Contents/Developer).
        bin_dir = tmp_path / "space_bin"
        bin_dir.mkdir()
        spaced_dev = tmp_path / "Applications" / "Xcode 27 beta.app" / "Contents" / "Developer"
        spaced_dev.mkdir(parents=True)
        (tmp_path / "Applications" / "Xcode 27 beta.app" / "Contents" / "Info.plist").write_text(
            "<plist/>", encoding="utf-8"
        )
        xb_called = tmp_path / "xb_space_called"
        defaults_args_log = tmp_path / "defaults_args.log"

        (bin_dir / "sw_vers").write_text("#!/bin/sh\necho 27.2\n", encoding="utf-8")
        (bin_dir / "sw_vers").chmod(0o755)
        (bin_dir / "xcode-select").write_text(
            f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(str(spaced_dev))}\n", encoding="utf-8"
        )
        (bin_dir / "xcode-select").chmod(0o755)
        (bin_dir / "defaults").write_text(
            "#!/bin/sh\n"
            f'printf "%s|%s|%s\\n" "$1" "$2" "$3" >> {shlex.quote(str(defaults_args_log))}\n'
            'if [ "$3" = "CFBundleIdentifier" ]; then echo "com.apple.dt.Xcode"; '
            'elif [ "$3" = "CFBundleShortVersionString" ]; then echo "27.2"; fi\n',
            encoding="utf-8",
        )
        (bin_dir / "defaults").chmod(0o755)
        (bin_dir / "xcodebuild").write_text(
            f"#!/bin/sh\ntouch {shlex.quote(str(xb_called))}\necho 'Xcode 99.0'\n",
            encoding="utf-8",
        )
        (bin_dir / "xcodebuild").chmod(0o755)
        (bin_dir / "xcrun").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (bin_dir / "xcrun").chmod(0o755)

        proc_space = subprocess.run(
            _bash_compat32_argv("-c", _ENV_PROBE_CMD),
            capture_output=True,
            text=True,
            env=_controlled_bash_env(bin_dir),
            timeout=15,
            check=False,
        )
        assert proc_space.returncode == 0, proc_space.stderr
        assert parse_guest_environment(proc_space.stdout).xcode_version == "Xcode 27.2"
        assert not xb_called.exists()
        assert "Xcode 27 beta.app/Contents/Developer/../Info" in defaults_args_log.read_text(
            encoding="utf-8"
        )

        # (c) Verify the fast-probe block in bootstrap-simulator.sh avoids xcodebuild with spaces.
        _write_python3_wrapper(bin_dir)
        resource = importlib.resources.files("simbox.guest").joinpath("bootstrap-simulator.sh")
        with importlib.resources.as_file(resource) as script_path:
            proc_bs_fast = subprocess.run(
                _bash_compat32_argv("-s", "--"),
                input=script_path.read_text(encoding="utf-8"),
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                timeout=15,
                check=False,
            )
        assert proc_bs_fast.returncode == 0, proc_bs_fast.stderr
        parsed_bs_fast = json.loads(proc_bs_fast.stdout)
        assert parsed_bs_fast["xcode_path"] == str(spaced_dev)
        assert parsed_bs_fast["xcode_version"] == "Xcode 27.2"
        assert not xb_called.exists()

        # (b) CLT-only (/Library/Developer/CommandLineTools) without ../Info.plist skips defaults
        # and falls back to xcodebuild cleanly in both _ENV_PROBE_CMD and bootstrap-simulator.sh.
        clt_dir = tmp_path / "Library" / "Developer" / "CommandLineTools"
        clt_dir.mkdir(parents=True)
        defaults_called = tmp_path / "defaults_clt_called"
        (bin_dir / "xcode-select").write_text(
            f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(str(clt_dir))}\n", encoding="utf-8"
        )
        (bin_dir / "xcode-select").chmod(0o755)
        (bin_dir / "defaults").write_text(
            f"#!/bin/sh\ntouch {shlex.quote(str(defaults_called))}\nexit 0\n", encoding="utf-8"
        )
        (bin_dir / "defaults").chmod(0o755)

        proc_clt = subprocess.run(
            _bash_compat32_argv("-c", _ENV_PROBE_CMD),
            capture_output=True,
            text=True,
            env=_controlled_bash_env(bin_dir),
            timeout=15,
            check=False,
        )
        assert proc_clt.returncode == 0, proc_clt.stderr
        assert parse_guest_environment(proc_clt.stdout).xcode_version == "Xcode 99.0"
        assert not defaults_called.exists()
        assert xb_called.exists()

        xb_called.unlink()
        with importlib.resources.as_file(resource) as script_path:
            proc_bs_clt = subprocess.run(
                _bash_compat32_argv("-s", "--"),
                input=script_path.read_text(encoding="utf-8"),
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                timeout=15,
                check=False,
            )
        assert proc_bs_clt.returncode == 0, proc_bs_clt.stderr
        parsed_bs_clt = json.loads(proc_bs_clt.stdout)
        assert parsed_bs_clt["xcode_path"] == str(clt_dir)
        assert parsed_bs_clt["xcode_version"] == "Xcode 99.0"
        assert not defaults_called.exists()
        assert xb_called.exists()

    def test_guest_scripts_piped_to_bash_compat32_survive_stdin_consuming_commands(
        self, tmp_path: Path
    ) -> None:
        # Stub external commands to drain stdin (`cat >/dev/null`); without `</dev/null` inside
        # the scripts, piped execution via `bash -O compat32 -s --` would lose the rest of the
        # script body and fail or truncate output.
        bin_dir = tmp_path / "pipe_bin"
        bin_dir.mkdir()
        defaults_log = tmp_path / "pipe_defaults.log"

        (bin_dir / "defaults").write_text(
            "#!/bin/sh\n"
            "cat >/dev/null\n"
            f'echo "$*" >> {shlex.quote(str(defaults_log))}\n'
            'if [ "$1" = "read" ]; then\n'
            '  if [ "$3" = "CFBundleIdentifier" ]; then echo "com.apple.dt.Xcode"; exit 0; fi\n'
            '  if [ "$3" = "CFBundleShortVersionString" ]; then echo "27.2"; exit 0; fi\n'
            '  if [ "$3" = "reduceMotion" ] || [ "$3" = "reduceTransparency" ]; then\n'
            "    echo 0\n"
            "    exit 0\n"
            "  fi\n"
            '  echo "The domain/default pair of ($2, $3) does not exist" >&2\n'
            "  exit 1\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        (bin_dir / "defaults").chmod(0o755)
        for tool in ("mdutil", "pmset", "launchctl", "xcrun", "sysctl"):
            (bin_dir / tool).write_text("#!/bin/sh\ncat >/dev/null\nexit 0\n", encoding="utf-8")
            (bin_dir / tool).chmod(0o755)
        (bin_dir / "sudo").write_text(
            '#!/bin/sh\ncat >/dev/null\nif [ "$1" = "-n" ]; then shift; fi\nexec "$@"\n',
            encoding="utf-8",
        )
        (bin_dir / "sudo").chmod(0o755)

        # 1. debloat-macos.sh piped into `bash -O compat32 -s -- --minimal-ui`
        debloat_env = _controlled_bash_env(bin_dir)
        debloat_env["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "isolated_pipe_etc_ssh")
        debloat_env["SIMBOX_GUEST_STATE_DIR"] = str(tmp_path / "isolated_pipe_state")
        debloat_res = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        with importlib.resources.as_file(debloat_res) as script_path:
            proc_debloat = subprocess.run(
                _bash_compat32_argv("-s", "--", "--minimal-ui"),
                input=script_path.read_text(encoding="utf-8"),
                capture_output=True,
                text=True,
                env=debloat_env,
                timeout=15,
                check=False,
            )
        assert proc_debloat.returncode == 0, proc_debloat.stderr
        assert "=== simbox macOS debloat summary ===" in proc_debloat.stdout
        assert "  + ui:reduce-motion" in proc_debloat.stdout
        logged = defaults_log.read_text(encoding="utf-8")
        assert "autohide-time-modifier" in logged
        assert "write com.apple.universalaccess reduceMotion -bool true" in logged
        assert "idleTime" in logged

        # 2. bootstrap-simulator.sh piped into `bash -O compat32 -s --` (both python3 stub failing
        # and working python3 paths).
        xcode_dev = tmp_path / "Xcode.app" / "Contents" / "Developer"
        xcode_dev.mkdir(parents=True)
        xcode_plist = tmp_path / "Xcode.app" / "Contents" / "Info.plist"
        xcode_plist.write_text("<plist/>", encoding="utf-8")
        (bin_dir / "sw_vers").write_text(
            "#!/bin/sh\ncat >/dev/null\necho 27.2.1\n", encoding="utf-8"
        )
        (bin_dir / "sw_vers").chmod(0o755)
        (bin_dir / "xcode-select").write_text(
            f"#!/bin/sh\ncat >/dev/null\necho {shlex.quote(str(xcode_dev))}\n", encoding="utf-8"
        )
        (bin_dir / "xcode-select").chmod(0o755)
        (bin_dir / "xcodebuild").write_text(
            "#!/bin/sh\ncat >/dev/null\necho 'Xcode 27.2'\n", encoding="utf-8"
        )
        (bin_dir / "xcodebuild").chmod(0o755)
        (bin_dir / "xcrun").write_text("#!/bin/sh\ncat >/dev/null\nexit 1\n", encoding="utf-8")
        (bin_dir / "xcrun").chmod(0o755)
        (bin_dir / "python3").write_text("#!/bin/sh\ncat >/dev/null\nexit 1\n", encoding="utf-8")
        (bin_dir / "python3").chmod(0o755)

        bs_res = importlib.resources.files("simbox.guest").joinpath("bootstrap-simulator.sh")
        with importlib.resources.as_file(bs_res) as script_path:
            bs_text = script_path.read_text(encoding="utf-8")
            proc_bs_fallback = subprocess.run(
                _bash_compat32_argv("-s", "--"),
                input=bs_text,
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                timeout=15,
                check=False,
            )
            assert proc_bs_fallback.returncode == 0, proc_bs_fallback.stderr
            parsed_fb = json.loads(proc_bs_fallback.stdout)
            assert parsed_fb["macos_version"] == "27.2.1"
            assert parsed_fb["xcode_version"] == "Xcode 27.2"
            assert parsed_fb["simctl_available"] is False

            _write_python3_wrapper(bin_dir)
            proc_bs_py = subprocess.run(
                _bash_compat32_argv("-s", "--"),
                input=bs_text,
                capture_output=True,
                text=True,
                env=_controlled_bash_env(bin_dir),
                timeout=15,
                check=False,
            )
            assert proc_bs_py.returncode == 0, proc_bs_py.stderr
            parsed_py = json.loads(proc_bs_py.stdout)
            assert parsed_py["macos_version"] == "27.2.1"
            assert parsed_py["xcode_version"] == "Xcode 27.2"

    def test_debloat_script_lossless_default_vs_minimal_ui_under_compat32(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        bin_dir = tmp_path / "debloat_bin"
        bin_dir.mkdir()
        defaults_log = tmp_path / "defaults.log"
        guest_state_dir = tmp_path / "isolated_guest_state"

        # Stateful-read / recording defaults stub:
        #   com.apple.universalaccess reduceMotion       -> 1 (user enabled Reduce Motion)
        #   com.apple.universalaccess reduceTransparency -> 0 (explicitly false)
        #   NSGlobalDomain NSAutomaticWindowAnimationsEnabled -> unset (exit 1)
        (bin_dir / "defaults").write_text(
            "#!/bin/sh\n"
            f'echo "$*" >> {shlex.quote(str(defaults_log))}\n'
            'if [ "$1" = "read" ]; then\n'
            '  if [ "$2" = "com.apple.universalaccess" ] && [ "$3" = "reduceMotion" ]; then\n'
            "    echo 1\n"
            "    exit 0\n"
            "  fi\n"
            '  if [ "$2" = "com.apple.universalaccess" ] && [ "$3" = "reduceTransparency" ]; then\n'
            "    echo 0\n"
            "    exit 0\n"
            "  fi\n"
            '  echo "The domain/default pair of ($2, $3) does not exist" >&2\n'
            "  exit 1\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        (bin_dir / "defaults").chmod(0o755)
        for tool in ("mdutil", "pmset", "launchctl", "xcrun", "sysctl"):
            t = bin_dir / tool
            t.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            t.chmod(0o755)
        sudo_stub = bin_dir / "sudo"
        sudo_stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        sudo_stub.chmod(0o755)

        isolated_env = _controlled_bash_env(bin_dir)
        isolated_env["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "isolated_etc_ssh")
        isolated_env["SIMBOX_GUEST_STATE_DIR"] = str(guest_state_dir)
        state_file = guest_state_dir / "minimal-ui.state"

        with importlib.resources.as_file(resource) as script_path:
            # 1. Bash 3.2 syntax check
            syn = subprocess.run(
                _bash_compat32_argv("-n", str(script_path)),
                capture_output=True,
                text=True,
                env=isolated_env,
                timeout=15,
                check=False,
            )
            assert syn.returncode == 0, syn.stderr

            # 2. Default lossless run with NO state file leaves user UI accessibility prefs
            #    100% untouched (never clobbers user-enabled Reduce Motion!).
            proc_default = subprocess.run(
                _bash_compat32_argv(
                    "-c",
                    'script="$1" && shift && source "$script"',
                    "_",
                    str(script_path),
                ),
                capture_output=True,
                text=True,
                env=isolated_env,
                timeout=15,
                check=False,
            )
            assert proc_default.returncode == 0, proc_default.stderr
            default_calls = defaults_log.read_text(encoding="utf-8")
            assert "autohide-time-modifier" in default_calls
            assert "Assistant Enabled" in default_calls
            assert "idleTime" in default_calls
            assert "reduceMotion" not in default_calls
            assert "reduceTransparency" not in default_calls
            assert "NSAutomaticWindowAnimationsEnabled" not in default_calls
            assert not state_file.exists()

            # 3. Opt-in --minimal-ui run snapshots pre-existing values into 0600 state file
            #    and applies minimal UI overrides.
            defaults_log.unlink()
            proc_min = subprocess.run(
                _bash_compat32_argv(
                    "-c",
                    'script="$1" && shift && source "$script" "$@"',
                    "_",
                    str(script_path),
                    "--minimal-ui",
                ),
                capture_output=True,
                text=True,
                env=isolated_env,
                timeout=15,
                check=False,
            )
            assert proc_min.returncode == 0, proc_min.stderr
            min_calls = defaults_log.read_text(encoding="utf-8")
            assert "write com.apple.universalaccess reduceMotion -bool true" in min_calls
            assert "write com.apple.universalaccess reduceTransparency -bool true" in min_calls
            assert (
                "write NSGlobalDomain NSAutomaticWindowAnimationsEnabled -bool false" in min_calls
            )
            assert "ui:reduce-motion" in proc_min.stdout
            assert "ui:reduce-transparency" in proc_min.stdout
            assert "ui:disable-window-anim" in proc_min.stdout
            assert state_file.is_file()
            assert (state_file.stat().st_mode & 0o777) == 0o600
            saved_state_text = state_file.read_text(encoding="utf-8")
            assert "reduceMotion=true\n" in saved_state_text
            assert "reduceTransparency=false\n" in saved_state_text
            assert "NSAutomaticWindowAnimationsEnabled=__UNSET__\n" in saved_state_text

            # Running --minimal-ui a second time after defaults now read post---minimal-ui
            # values (1 / 1 / 0) MUST NOT overwrite the original pre---minimal-ui snapshot!
            (bin_dir / "defaults").write_text(
                "#!/bin/sh\n"
                f'echo "$*" >> {shlex.quote(str(defaults_log))}\n'
                'if [ "$1" = "read" ]; then\n'
                '  if [ "$2" = "com.apple.universalaccess" ]'
                ' && [ "$3" = "reduceMotion" ]; then\n'
                "    echo 1\n"
                "    exit 0\n"
                "  fi\n"
                '  if [ "$2" = "com.apple.universalaccess" ]'
                ' && [ "$3" = "reduceTransparency" ]; then\n'
                "    echo 1\n"
                "    exit 0\n"
                "  fi\n"
                '  if [ "$2" = "NSGlobalDomain" ]'
                ' && [ "$3" = "NSAutomaticWindowAnimationsEnabled" ]; then\n'
                "    echo 0\n"
                "    exit 0\n"
                "  fi\n"
                '  echo "The domain/default pair of ($2, $3) does not exist" >&2\n'
                "  exit 1\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            (bin_dir / "defaults").chmod(0o755)
            proc_min_2 = subprocess.run(
                _bash_compat32_argv(str(script_path), "--minimal-ui"),
                capture_output=True,
                text=True,
                env=isolated_env,
                timeout=15,
                check=False,
            )
            assert proc_min_2.returncode == 0, proc_min_2.stderr
            assert state_file.read_text(encoding="utf-8") == saved_state_text

            # 4. Subsequent default run restores exact pre---minimal-ui values (including
            #    preserving user's reduceMotion=true and deleting originally-unset key)
            #    and removes minimal-ui.state on success.
            defaults_log.unlink()
            proc_restore_from_state = subprocess.run(
                _bash_compat32_argv(str(script_path)),
                capture_output=True,
                text=True,
                env=isolated_env,
                timeout=15,
                check=False,
            )
            assert proc_restore_from_state.returncode == 0, proc_restore_from_state.stderr
            restored_calls = defaults_log.read_text(encoding="utf-8")
            assert "write com.apple.universalaccess reduceMotion -bool true" in restored_calls
            assert (
                "write com.apple.universalaccess reduceTransparency -bool false" in restored_calls
            )
            assert "delete NSGlobalDomain NSAutomaticWindowAnimationsEnabled" in restored_calls
            assert "ui:restore-motion" in proc_restore_from_state.stdout
            assert "ui:restore-transparency" in proc_restore_from_state.stdout
            assert "ui:restore-window-anim" in proc_restore_from_state.stdout
            assert not state_file.exists()

            # 5. Explicit --restore-ui resets legacy VM defaults even without a state file.
            defaults_log.unlink()
            proc_explicit_restore = subprocess.run(
                _bash_compat32_argv(str(script_path), "--restore-ui"),
                capture_output=True,
                text=True,
                env=isolated_env,
                timeout=15,
                check=False,
            )
            assert proc_explicit_restore.returncode == 0, proc_explicit_restore.stderr
            explicit_calls = defaults_log.read_text(encoding="utf-8")
            assert "write com.apple.universalaccess reduceMotion -bool false" in explicit_calls
            assert (
                "write com.apple.universalaccess reduceTransparency -bool false" in explicit_calls
            )
            assert (
                "write NSGlobalDomain NSAutomaticWindowAnimationsEnabled -bool true"
                in explicit_calls
            )

            # 6. Combining --minimal-ui and --restore-ui exits 2.
            conflict_proc = subprocess.run(
                _bash_compat32_argv(str(script_path), "--minimal-ui", "--restore-ui"),
                capture_output=True,
                text=True,
                env=isolated_env,
                timeout=15,
                check=False,
            )
            assert conflict_proc.returncode == 2
            assert "cannot combine --minimal-ui with --restore-ui" in conflict_proc.stderr

            # 7. --help exits 0; unknown flag exits 2.
            help_proc = subprocess.run(
                [_bash_executable(), str(script_path), "--help"],
                capture_output=True,
                text=True,
                env=isolated_env,
                timeout=15,
                check=False,
            )
            assert help_proc.returncode == 0
            assert "--minimal-ui" in help_proc.stdout
            assert "--restore-ui" in help_proc.stdout

            bad_proc = subprocess.run(
                [_bash_executable(), str(script_path), "--unknown-flag"],
                capture_output=True,
                text=True,
                env=isolated_env,
                timeout=15,
                check=False,
            )
            assert bad_proc.returncode == 2
            assert "unknown option" in bad_proc.stderr

    def test_debloat_script_wave2_sim_daemons_xcode_and_sshd_rollback_under_compat32(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        bin_dir = tmp_path / "wave2_bin"
        bin_dir.mkdir()
        call_log = tmp_path / "calls.log"
        chmod_log = tmp_path / "chmod.log"
        sshd_mode = tmp_path / "sshd_mode.txt"
        sshd_mode.write_text("ok", encoding="utf-8")

        etc_ssh = tmp_path / "etc_ssh"
        sshd_conf_d = etc_ssh / "sshd_config.d"
        sshd_conf_d.mkdir(parents=True)
        (etc_ssh / "sshd_config").write_text(
            "# comment\nInclude /etc/ssh/sshd_config.d/*\n", encoding="utf-8"
        )

        # Stub defaults, sysctl, launchctl, xcrun, sudo, sshd, mdutil, pmset, pgrep, and chmod
        (bin_dir / "defaults").write_text(
            f'#!/bin/sh\ncat >/dev/null\necho "defaults $*" >> {shlex.quote(str(call_log))}\n',
            encoding="utf-8",
        )
        (bin_dir / "sysctl").write_text(
            "#!/bin/sh\ncat >/dev/null\necho 8\n",
            encoding="utf-8",
        )
        (bin_dir / "launchctl").write_text(
            f'#!/bin/sh\necho "launchctl $*" >> {shlex.quote(str(call_log))}\n',
            encoding="utf-8",
        )
        (bin_dir / "xcrun").write_text(
            f"#!/bin/sh\ncat >/dev/null\n"
            f'echo "xcrun $*" >> {shlex.quote(str(call_log))}\n'
            f'if [ "$1" = "simctl" ] && [ "$2" = "list" ]; then\n'
            f'  echo "== Devices =="\n'
            f'  echo "-- iOS 26.5 --"\n'
            f'  echo "    iPhone 16 Pro (A1B2C3D4-1111-2222-3333-444455556666) (Booted)"\n'
            f'  echo "-- watchOS 26.5 --"\n'
            f'  echo "    Apple Watch Ultra (99999999-AAAA-BBBB-CCCC-DDDDDDDDDDDD) (Booted)"\n'
            f'  echo "-- tvOS 26.5 --"\n'
            f'  echo "    Apple TV 4K (88888888-AAAA-BBBB-CCCC-DDDDDDDDDDDD) (Booted)"\n'
            f"fi\n",
            encoding="utf-8",
        )
        (bin_dir / "sudo").write_text(
            '#!/bin/sh\nif [ "$1" = "-n" ]; then shift; fi\nexec "$@"\n',
            encoding="utf-8",
        )
        (bin_dir / "sshd").write_text(
            f"#!/bin/sh\ncat >/dev/null\n"
            f'echo "sshd $*" >> {shlex.quote(str(call_log))}\n'
            f'mode="$(cat {shlex.quote(str(sshd_mode))})"\n'
            f'if [ "$mode" = "fail" ]; then exit 1; fi\n'
            f'if [ "$1" = "-T" ]; then\n'
            f'  printf "port 22\\nmaxsessions 32\\n"\n'
            f"fi\n"
            f"exit 0\n",
            encoding="utf-8",
        )
        real_chmod = next((p for p in ("/usr/bin/chmod", "/bin/chmod") if os.path.exists(p)), None)
        assert real_chmod is not None, "chmod binary not found in /usr/bin or /bin"
        (bin_dir / "chmod").write_text(
            f"#!/bin/sh\n"
            f'echo "$*" >> {shlex.quote(str(chmod_log))}\n'
            f'exec {shlex.quote(real_chmod)} "$@"\n',
            encoding="utf-8",
        )
        for tool in ("mdutil", "pmset"):
            (bin_dir / tool).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (bin_dir / "pgrep").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        for script in bin_dir.iterdir():
            script.chmod(0o755)

        env = _controlled_bash_env(bin_dir)
        env["SIMBOX_SSHD_ETC_DIR"] = str(etc_ssh)

        with importlib.resources.as_file(resource) as script_path:
            script_text = script_path.read_text(encoding="utf-8")

            # 1. Full piped execution under compat32
            proc = subprocess.run(
                _bash_compat32_argv("-s", "--"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert proc.returncode == 0, proc.stderr
            calls = call_log.read_text(encoding="utf-8")
            assert (
                "xcrun simctl spawn A1B2C3D4-1111-2222-3333-444455556666 "
                "launchctl disable user/foreground/com.apple.mediaanalysisd"
            ) in calls
            assert (
                "xcrun simctl spawn A1B2C3D4-1111-2222-3333-444455556666 "
                "launchctl remove com.apple.siriknowledged"
            ) in calls
            # Non-iOS (watchOS / tvOS) booted simulators must NOT be touched automatically
            assert "99999999-AAAA-BBBB-CCCC-DDDDDDDDDDDD" not in calls
            assert "88888888-AAAA-BBBB-CCCC-DDDDDDDDDDDD" not in calls
            assert "launchctl disable system/com.apple.SubmitDiagInfo" in calls
            # hw.ncpu=8 must be clamped to 4 for 8 GiB RAM VMs
            assert (
                "defaults write com.apple.dt.Xcode "
                "IDEBuildOperationMaxNumberOfConcurrentCompileTasks -int 4"
            ) in calls
            # BSD chmod syntax: -- BEFORE mode 644
            chmod_calls = chmod_log.read_text(encoding="utf-8")
            assert "-- 644 " in chmod_calls
            # sshd_config.d/99-simbox.conf installed & validated via sshd -t (without UseDNS)
            conf_file = sshd_conf_d / "99-simbox.conf"
            assert conf_file.is_file()
            conf_text = conf_file.read_text(encoding="utf-8")
            assert "UseDNS" not in conf_text
            assert "MaxSessions 32" in conf_text
            assert "MaxStartups 32:30:64" in conf_text
            assert "sshd -t -f " in calls
            # Empty SKIPPED array must print zero stray blank bullets under Bash 3.2
            assert "Skipped/Warnings (0):" in proc.stdout
            assert "\n  - " not in proc.stdout

            # 2. Legacy simbox-managed 99-simbox.conf (with UseDNS no) upgrades cleanly
            #    when sshd -t passes, removing UseDNS no.
            legacy_managed = "# Managed by simbox\nUseDNS no\nMaxSessions 16\n"
            conf_file.write_text(legacy_managed, encoding="utf-8")
            proc_upgrade = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert proc_upgrade.returncode == 0, proc_upgrade.stderr
            upgraded_text = conf_file.read_text(encoding="utf-8")
            assert "UseDNS" not in upgraded_text
            assert "MaxSessions 32" in upgraded_text

            # 3. Administrator-owned 99-simbox.conf (no simbox header OR extra custom
            #    directive alongside simbox header) is NEVER overwritten or deleted.
            for admin_content in (
                "# Custom admin sshd settings\nClientAliveInterval 60\n",
                "# Managed by simbox\nMaxSessions 32\nClientAliveInterval 60\n",
            ):
                conf_file.write_text(admin_content, encoding="utf-8")
                proc_admin = subprocess.run(
                    _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=15,
                    check=False,
                )
                assert proc_admin.returncode == 0, proc_admin.stderr
                assert conf_file.read_text(encoding="utf-8") == admin_content
                assert "custom administrator settings; left untouched" in proc_admin.stdout

            # 4. Failed sshd -t rolls back a simbox-managed 99-simbox.conf cleanly
            conf_file.write_text(legacy_managed, encoding="utf-8")
            sshd_mode.write_text("fail", encoding="utf-8")
            call_log.unlink()
            proc_rb = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert proc_rb.returncode == 0, proc_rb.stderr
            assert conf_file.read_text(encoding="utf-8") == legacy_managed
            assert "rolled back" in proc_rb.stdout
            assert "xcrun simctl spawn" not in call_log.read_text(encoding="utf-8")

            # 3. Explicit --sim-udid targets only that UDID; invalid --sim-udid exits 2
            call_log.unlink()
            proc_udid = subprocess.run(
                _bash_compat32_argv(
                    "-s", "--", "--sim-udid", "DEADBEEF-0000-1111-2222-333344445555"
                ),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert proc_udid.returncode == 0, proc_udid.stderr
            assert "DEADBEEF-0000-1111-2222-333344445555" in call_log.read_text(encoding="utf-8")

            bad_udid = subprocess.run(
                _bash_compat32_argv("-s", "--", "--sim-udid", "-evil"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert bad_udid.returncode == 2
            assert "invalid --sim-udid" in bad_udid.stderr

    def test_debloat_script_hardening_sshd_modes_symlinks_uuid_ncpu_and_case_insensitive_include(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        bin_dir = tmp_path / "harden_bin"
        bin_dir.mkdir()
        call_log = tmp_path / "harden_calls.log"
        sshd_mode = tmp_path / "sshd_mode.txt"
        sshd_mode.write_text("fail", encoding="utf-8")

        etc_ssh = tmp_path / "etc_ssh"
        sshd_conf_d = etc_ssh / "sshd_config.d"
        sshd_conf_d.mkdir(parents=True)
        # Case-insensitive `include` directive with *.conf glob
        (etc_ssh / "sshd_config").write_text(
            'include "/etc/ssh/sshd_config.d/*.conf"\n', encoding="utf-8"
        )

        (bin_dir / "defaults").write_text(
            f'#!/bin/sh\ncat >/dev/null\necho "defaults $*" >> {shlex.quote(str(call_log))}\n',
            encoding="utf-8",
        )
        # Leading-zero ncpu ("08") must NOT trigger bash octal error and must clamp to 4
        (bin_dir / "sysctl").write_text("#!/bin/sh\ncat >/dev/null\necho 08\n", encoding="utf-8")
        (bin_dir / "launchctl").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        # Parenthesized simulator device name + non-UUID noise
        (bin_dir / "xcrun").write_text(
            f"#!/bin/sh\ncat >/dev/null\n"
            f'echo "xcrun $*" >> {shlex.quote(str(call_log))}\n'
            f'if [ "$1" = "simctl" ] && [ "$2" = "list" ]; then\n'
            f'  echo "== Devices =="\n'
            f'  echo "-- watchOS 26.5 --"\n'
            f'  echo "    Apple Watch (99999999-AAAA-BBBB-CCCC-DDDDDDDDDDDD) (Booted)"\n'
            f'  echo "-- iOS 26.5 --"\n'
            f'  echo "    iPhone 17 Pro (Test) (A1B2C3D4-1111-2222-3333-444455556666) (Booted)"\n'
            f'  echo "    Bogus (NOT-A-UUID) (Booted)"\n'
            f"fi\n",
            encoding="utf-8",
        )
        (bin_dir / "sudo").write_text(
            '#!/bin/sh\nif [ "$1" = "-n" ]; then shift; fi\nexec "$@"\n',
            encoding="utf-8",
        )
        (bin_dir / "sshd").write_text(
            f"#!/bin/sh\ncat >/dev/null\n"
            f'mode="$(cat {shlex.quote(str(sshd_mode))})"\n'
            f'if [ "$mode" = "fail" ]; then exit 1; fi\n'
            f"exit 0\n",
            encoding="utf-8",
        )
        for tool in ("mdutil", "pmset"):
            (bin_dir / tool).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (bin_dir / "pgrep").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        for script in bin_dir.iterdir():
            script.chmod(0o755)

        env = _controlled_bash_env(bin_dir)
        env["SIMBOX_SSHD_ETC_DIR"] = str(etc_ssh)

        with importlib.resources.as_file(resource) as script_path:
            script_text = script_path.read_text(encoding="utf-8")

            # 1. Newly created 99-simbox.conf is deleted on sshd -t failure; no temp files left;
            # leading-zero 08 clamped to 4; parenthesized device name UUID extracted cleanly.
            conf_file = sshd_conf_d / "99-simbox.conf"
            assert not conf_file.exists()
            proc_new_fail = subprocess.run(
                _bash_compat32_argv("-s", "--"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert proc_new_fail.returncode == 0, proc_new_fail.stderr
            assert not conf_file.exists()
            assert list(sshd_conf_d.iterdir()) == []
            assert "rolled back" in proc_new_fail.stdout
            calls = call_log.read_text(encoding="utf-8")
            assert "A1B2C3D4-1111-2222-3333-444455556666" in calls
            assert "99999999-AAAA-BBBB-CCCC-DDDDDDDDDDDD" not in calls
            assert "NOT-A-UUID" not in calls
            assert "IDEBuildOperationMaxNumberOfConcurrentCompileTasks -int 4" in calls

            # 2. Existing simbox-managed 99-simbox.conf with mode 0600 preserves mode on rollback
            managed_prev = "# Managed by simbox\nMaxSessions 16\n"
            conf_file.write_text(managed_prev, encoding="utf-8")
            conf_file.chmod(0o600)
            proc_keep_mode = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert proc_keep_mode.returncode == 0, proc_keep_mode.stderr
            assert conf_file.read_text(encoding="utf-8") == managed_prev
            assert (conf_file.stat().st_mode & 0o777) == 0o600
            assert [p.name for p in sshd_conf_d.iterdir()] == ["99-simbox.conf"]

            # 3. Symlinked or directory 99-simbox.conf is rejected without modification
            sshd_mode.write_text("ok", encoding="utf-8")
            outside_target = tmp_path / "outside_sshd.conf"
            outside_target.write_text("# untouched\n", encoding="utf-8")
            conf_file.unlink()
            conf_file.symlink_to(outside_target)
            proc_sym = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert proc_sym.returncode == 0, proc_sym.stderr
            assert "symlink or non-regular file" in proc_sym.stdout
            assert outside_target.read_text(encoding="utf-8") == "# untouched\n"

            conf_file.unlink()
            conf_file.mkdir()
            proc_dir = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert proc_dir.returncode == 0, proc_dir.stderr
            assert "symlink or non-regular file" in proc_dir.stdout
            assert conf_file.is_dir()
            conf_file.rmdir()

            # 4. Failed rollback preserves backup_tmp intact and reports its exact path
            managed_keep = "# Managed by simbox\nMaxSessions 24\n"
            conf_file.write_text(managed_keep, encoding="utf-8")
            conf_file.chmod(0o600)
            sshd_mode.write_text("fail", encoding="utf-8")
            real_mv = next((p for p in ("/usr/bin/mv", "/bin/mv") if os.path.exists(p)), None)
            assert real_mv is not None
            mv_count = tmp_path / "mv_count.txt"
            mv_count.write_text("0", encoding="utf-8")
            (bin_dir / "mv").write_text(
                f"#!/bin/sh\n"
                f'n="$(cat {shlex.quote(str(mv_count))})"\n'
                f'n="$((n + 1))"\n'
                f'echo "$n" > {shlex.quote(str(mv_count))}\n'
                f'if [ "$n" -eq 2 ]; then exit 1; fi\n'
                f'exec {shlex.quote(real_mv)} "$@"\n',
                encoding="utf-8",
            )
            (bin_dir / "mv").chmod(0o755)
            proc_rb_fail = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert proc_rb_fail.returncode == 0, proc_rb_fail.stderr
            preserved = [p for p in sshd_conf_d.iterdir() if p.name.startswith(".99-simbox.tmp.")]
            assert len(preserved) == 1
            assert preserved[0].read_text(encoding="utf-8") == managed_keep
            assert str(preserved[0]) in proc_rb_fail.stderr
            assert str(preserved[0]) in proc_rb_fail.stdout
            (bin_dir / "mv").unlink()
            preserved[0].unlink()
            conf_file.unlink()

            # 5. Symlinked sshd_config is rejected without touching sshd_config.d
            sshd_mode.write_text("ok", encoding="utf-8")
            real_sshd_conf = tmp_path / "real_sshd_config"
            real_sshd_conf.write_text('include "/etc/ssh/sshd_config.d/*.conf"\n', encoding="utf-8")
            (etc_ssh / "sshd_config").unlink()
            (etc_ssh / "sshd_config").symlink_to(real_sshd_conf)
            proc_sym_conf = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert proc_sym_conf.returncode == 0, proc_sym_conf.stderr
            assert not conf_file.exists()

            # 6. Strict 8-4-4-4-12 UUID validation rejects non-UUID hex strings
            for bad_uuid in ("DEADBEEF", "12345678-1234-1234-1234-1234567890A", "1234-5678"):
                proc_bad = subprocess.run(
                    _bash_compat32_argv("-s", "--", "--sim-udid", bad_uuid),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=15,
                    check=False,
                )
                assert proc_bad.returncode == 2
                assert "invalid --sim-udid" in proc_bad.stderr

    def test_debloat_script_sshd_rm_rollback_failure_signal_backup_and_empty_applied(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        bin_dir = tmp_path / "polish_bin"
        bin_dir.mkdir()
        etc_ssh = tmp_path / "etc_ssh"
        sshd_conf_d = etc_ssh / "sshd_config.d"
        sshd_conf_d.mkdir(parents=True)
        (etc_ssh / "sshd_config").write_text(
            'include "/etc/ssh/sshd_config.d/*.conf"\n', encoding="utf-8"
        )
        conf_file = sshd_conf_d / "99-simbox.conf"

        for tool in ("defaults", "launchctl", "xcrun", "mdutil", "pmset"):
            (bin_dir / tool).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (bin_dir / "pgrep").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (bin_dir / "sysctl").write_text("#!/bin/sh\necho 4\n", encoding="utf-8")
        (bin_dir / "sudo").write_text(
            '#!/bin/sh\nif [ "$1" = "-n" ]; then shift; fi\nexec "$@"\n',
            encoding="utf-8",
        )
        (bin_dir / "sshd").write_text("#!/bin/sh\ncat >/dev/null\nexit 1\n", encoding="utf-8")

        real_rm = next((p for p in ("/usr/bin/rm", "/bin/rm") if os.path.exists(p)), None)
        assert real_rm is not None
        (bin_dir / "rm").write_text(
            f"#!/bin/sh\n"
            f'for arg in "$@"; do\n'
            f'  case "$arg" in\n'
            f"    */99-simbox.conf) exit 1 ;;\n"
            f"  esac\n"
            f"done\n"
            f'exec {shlex.quote(real_rm)} "$@"\n',
            encoding="utf-8",
        )
        for script in bin_dir.iterdir():
            script.chmod(0o755)

        env = _controlled_bash_env(bin_dir)
        env["SIMBOX_SSHD_ETC_DIR"] = str(etc_ssh)

        with importlib.resources.as_file(resource) as script_path:
            script_text = script_path.read_text(encoding="utf-8")

            # 1. Newly-created 99-simbox.conf rm failure reports rollback failure (not rolled back)
            assert not conf_file.exists()
            proc_rm_fail = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            assert proc_rm_fail.returncode == 0, proc_rm_fail.stderr
            assert "rollback failed" in proc_rm_fail.stdout
            assert "could not remove" in proc_rm_fail.stdout
            assert "rollback failed" in proc_rm_fail.stderr
            assert "rolled back" not in proc_rm_fail.stdout
            (bin_dir / "rm").unlink()
            conf_file.unlink()

            # 2a. SIGTERM during sshd -t actively rolls back pre-existing simbox-managed config
            #     to the live 99-simbox.conf path (leaving zero stray temp files).
            pre_sig_content = "# Managed by simbox\nMaxSessions 16\n"
            conf_file.write_text(pre_sig_content, encoding="utf-8")
            ready_file = tmp_path / "sshd_ready"
            ready_tmp = tmp_path / "sshd_ready.tmp"
            (bin_dir / "sshd").write_text(
                f"#!/bin/sh\ncat >/dev/null\n"
                f"echo ready > {shlex.quote(str(ready_tmp))}\n"
                f"mv -f {shlex.quote(str(ready_tmp))} {shlex.quote(str(ready_file))}\n"
                f"sleep 30\n",
                encoding="utf-8",
            )
            (bin_dir / "sshd").chmod(0o755)

            proc_sig = subprocess.Popen(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                start_new_session=True,
            )
            try:
                assert proc_sig.stdin is not None
                proc_sig.stdin.write(script_text)
                proc_sig.stdin.close()
                deadline = time.monotonic() + 10.0
                while not ready_file.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                assert ready_file.exists(), "sshd stub did not reach validation step"
                os.killpg(proc_sig.pid, signal.SIGTERM)
                proc_sig.wait(timeout=10.0)
            finally:
                if proc_sig.poll() is None:
                    with contextlib.suppress(OSError):
                        os.killpg(proc_sig.pid, signal.SIGKILL)
                    proc_sig.wait(timeout=5.0)
                if proc_sig.stdout is not None:
                    proc_sig.stdout.close()
                if proc_sig.stderr is not None:
                    proc_sig.stderr.close()

            assert proc_sig.returncode == 143
            assert conf_file.is_file()
            assert conf_file.read_text(encoding="utf-8") == pre_sig_content
            assert [p.name for p in sshd_conf_d.iterdir()] == ["99-simbox.conf"]

            # 2b. SIGTERM during sshd -t on a first-time install removes the unvalidated
            #     live 99-simbox.conf cleanly (leaving sshd_config.d empty).
            conf_file.unlink()
            ready_file.unlink()
            proc_sig_new = subprocess.Popen(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                start_new_session=True,
            )
            try:
                assert proc_sig_new.stdin is not None
                proc_sig_new.stdin.write(script_text)
                proc_sig_new.stdin.close()
                deadline = time.monotonic() + 10.0
                while not ready_file.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                assert ready_file.exists(), "sshd stub did not reach validation step (first-time)"
                os.killpg(proc_sig_new.pid, signal.SIGTERM)
                proc_sig_new.wait(timeout=10.0)
            finally:
                if proc_sig_new.poll() is None:
                    with contextlib.suppress(OSError):
                        os.killpg(proc_sig_new.pid, signal.SIGKILL)
                    proc_sig_new.wait(timeout=5.0)
                if proc_sig_new.stdout is not None:
                    proc_sig_new.stdout.close()
                if proc_sig_new.stderr is not None:
                    proc_sig_new.stderr.close()

            assert proc_sig_new.returncode == 143
            assert not conf_file.exists()
            assert list(sshd_conf_d.iterdir()) == []

            # 3. Empty APPLIED array prints zero stray blank bullets under Bash 3.2
            empty_bin = tmp_path / "empty_applied_bin"
            empty_bin.mkdir()
            for tool in (
                "defaults",
                "launchctl",
                "mdutil",
                "pmset",
                "sudo",
                "sysctl",
                "xcrun",
                "sshd",
            ):
                t = empty_bin / tool
                t.write_text("#!/bin/sh\ncat >/dev/null\nexit 1\n", encoding="utf-8")
                t.chmod(0o755)
            empty_env = _controlled_bash_env(empty_bin)
            empty_env["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            proc_empty = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=empty_env,
                timeout=15,
                check=False,
            )
            assert proc_empty.returncode == 0, proc_empty.stderr
            assert "Applied (0):" in proc_empty.stdout
            assert "\n  + " not in proc_empty.stdout

    def test_debloat_script_state_and_privileged_sshd_edge_cases_under_compat32(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        bin_dir = tmp_path / "edge_bin"
        bin_dir.mkdir()
        defaults_log = tmp_path / "defaults.log"
        defaults_fail_key = tmp_path / "defaults_fail_key.txt"
        defaults_fail_key.write_text("", encoding="utf-8")

        (bin_dir / "defaults").write_text(
            "#!/bin/sh\n"
            f'echo "$*" >> {shlex.quote(str(defaults_log))}\n'
            f'fail_key="$(cat {shlex.quote(str(defaults_fail_key))})"\n'
            'if [ -n "$fail_key" ] && [ "$1" = "write" ] && [ "$3" = "$fail_key" ]; then\n'
            "  exit 1\n"
            "fi\n"
            'if [ "$1" = "read" ]; then\n'
            '  echo "The domain/default pair of ($2, $3) does not exist" >&2\n'
            "  exit 1\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        for tool in ("mdutil", "pmset", "launchctl", "xcrun"):
            (bin_dir / tool).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (bin_dir / "pgrep").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (bin_dir / "sysctl").write_text("#!/bin/sh\necho 4\n", encoding="utf-8")
        (bin_dir / "sudo").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        for script in bin_dir.iterdir():
            script.chmod(0o755)

        with importlib.resources.as_file(resource) as script_path:
            script_text = script_path.read_text(encoding="utf-8")

            # 1. Partial restore failure preserves minimal-ui.state intact
            state_dir = tmp_path / "partial_state"
            state_dir.mkdir()
            state_file = state_dir / "minimal-ui.state"
            state_payload = (
                "reduceMotion=true\n"
                "reduceTransparency=false\n"
                "NSAutomaticWindowAnimationsEnabled=__UNSET__\n"
            )
            state_file.write_text(state_payload, encoding="utf-8")
            defaults_fail_key.write_text("reduceTransparency", encoding="utf-8")
            env_partial = _controlled_bash_env(bin_dir)
            env_partial["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_partial["SIMBOX_GUEST_STATE_DIR"] = str(state_dir)

            proc_partial = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_partial,
                timeout=15,
                check=False,
            )
            assert proc_partial.returncode == 0, proc_partial.stderr
            assert state_file.is_file()
            assert state_file.read_text(encoding="utf-8") == state_payload
            assert "ui:restore-transparency (defaults write failed)" in proc_partial.stdout
            defaults_fail_key.write_text("", encoding="utf-8")

            # 2. Symlinked $STATE_DIR is rejected across --minimal-ui (fail-closed),
            #    default restore, and --restore-ui cleanup (never deletes through symlink)
            real_target_dir = tmp_path / "real_state_target"
            real_target_dir.mkdir()
            sentinel_state = real_target_dir / "minimal-ui.state"
            sentinel_state.write_text(state_payload, encoding="utf-8")
            symlink_state_dir = tmp_path / "symlink_state_dir"
            symlink_state_dir.symlink_to(real_target_dir)

            env_sym = _controlled_bash_env(bin_dir)
            env_sym["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_sym["SIMBOX_GUEST_STATE_DIR"] = str(symlink_state_dir)

            defaults_log.unlink(missing_ok=True)
            proc_sym_min = subprocess.run(
                _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_sym,
                timeout=15,
                check=False,
            )
            assert proc_sym_min.returncode == 0, proc_sym_min.stderr
            assert "is a symlink or non-directory" in proc_sym_min.stdout
            assert "ui:minimal-ui (skipped" in proc_sym_min.stdout
            sym_min_calls = defaults_log.read_text(encoding="utf-8")
            assert "reduceMotion" not in sym_min_calls
            assert "reduceTransparency" not in sym_min_calls
            assert "NSAutomaticWindowAnimationsEnabled" not in sym_min_calls
            assert sentinel_state.read_text(encoding="utf-8") == state_payload

            defaults_log.unlink(missing_ok=True)
            proc_sym_def = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_sym,
                timeout=15,
                check=False,
            )
            assert proc_sym_def.returncode == 0, proc_sym_def.stderr
            assert "ui:restore-state (" in proc_sym_def.stdout
            assert "symlink or non-directory" in proc_sym_def.stdout
            assert sentinel_state.is_file()
            sym_def_calls = defaults_log.read_text(encoding="utf-8")
            assert "reduceMotion" not in sym_def_calls

            defaults_log.unlink(missing_ok=True)
            proc_sym_restore = subprocess.run(
                _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_sym,
                timeout=15,
                check=False,
            )
            assert proc_sym_restore.returncode == 0, proc_sym_restore.stderr
            assert "ui:restore-ui (" in proc_sym_restore.stdout
            assert "symlink or non-directory" in proc_sym_restore.stdout
            assert "reduceMotion" not in defaults_log.read_text(encoding="utf-8")
            assert sentinel_state.is_file()
            assert sentinel_state.read_text(encoding="utf-8") == state_payload

            # 3. Unreadable minimal-ui.state is non-fatal under set -e and runs steps 4-8
            unreadable_dir = tmp_path / "unreadable_state"
            unreadable_dir.mkdir()
            unreadable_file = unreadable_dir / "minimal-ui.state"
            unreadable_file.write_text(state_payload, encoding="utf-8")
            env_unreadable = _controlled_bash_env(bin_dir)
            env_unreadable["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_unreadable["SIMBOX_GUEST_STATE_DIR"] = str(unreadable_dir)
            if os.geteuid() != 0:
                unreadable_file.chmod(0o000)
                try:
                    proc_unread = subprocess.run(
                        _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                        input=script_text,
                        capture_output=True,
                        text=True,
                        env=env_unreadable,
                        timeout=15,
                        check=False,
                    )
                finally:
                    unreadable_file.chmod(0o600)
                assert proc_unread.returncode == 0, proc_unread.stderr
                assert "ui:restore-state (state file unreadable)" in proc_unread.stdout
                assert "screensaver:off" in proc_unread.stdout
                assert "xcode:max-compile-tasks" in proc_unread.stdout
                assert unreadable_file.is_file()

            # 4. Restricted 0700 root-owned sshd_config.d (simulated via 0000 dir + sudo stub
            #    temporarily opening perms) never fails open to overwrite custom 99-simbox.conf
            etc_ssh = tmp_path / "restricted_etc_ssh"
            sshd_conf_d = etc_ssh / "sshd_config.d"
            sshd_conf_d.mkdir(parents=True)
            sshd_conf = etc_ssh / "sshd_config"
            sshd_conf.write_text("Include /etc/ssh/sshd_config.d/*.conf\n", encoding="utf-8")
            custom_conf = sshd_conf_d / "99-simbox.conf"
            custom_admin = "# Custom admin sshd settings\nClientAliveInterval 60\n"
            custom_conf.write_text(custom_admin, encoding="utf-8")

            priv_bin = tmp_path / "priv_sshd_bin"
            priv_bin.mkdir()
            for tool in ("defaults", "mdutil", "pmset", "launchctl", "xcrun", "sshd"):
                (priv_bin / tool).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (priv_bin / "pgrep").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            (priv_bin / "sysctl").write_text("#!/bin/sh\necho 4\n", encoding="utf-8")
            sudo_log = tmp_path / "sudo_priv.log"
            real_chmod = next(
                (p for p in ("/usr/bin/chmod", "/bin/chmod") if os.path.exists(p)), None
            )
            assert real_chmod is not None
            (priv_bin / "sudo").write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "-n" ]; then shift; fi\n'
                f'echo "$*" >> {shlex.quote(str(sudo_log))}\n'
                f"{shlex.quote(real_chmod)} 700 {shlex.quote(str(sshd_conf_d))}\n"
                f"{shlex.quote(real_chmod)} 600 {shlex.quote(str(sshd_conf))}\n"
                '"$@"\n'
                "rc=$?\n"
                f"{shlex.quote(real_chmod)} 000 {shlex.quote(str(sshd_conf))}\n"
                f"{shlex.quote(real_chmod)} 000 {shlex.quote(str(sshd_conf_d))}\n"
                'exit "$rc"\n',
                encoding="utf-8",
            )
            for script in priv_bin.iterdir():
                script.chmod(0o755)

            env_priv = _controlled_bash_env(priv_bin)
            env_priv["SIMBOX_SSHD_ETC_DIR"] = str(etc_ssh)
            env_priv["SIMBOX_GUEST_STATE_DIR"] = str(tmp_path / "priv_state")
            sshd_conf.chmod(0o000)
            sshd_conf_d.chmod(0o000)
            try:
                proc_priv = subprocess.run(
                    _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env_priv,
                    timeout=15,
                    check=False,
                )
            finally:
                sshd_conf_d.chmod(0o700)
                sshd_conf.chmod(0o600)

            assert proc_priv.returncode == 0, proc_priv.stderr
            assert "custom administrator settings; left untouched" in proc_priv.stdout
            assert custom_conf.read_text(encoding="utf-8") == custom_admin
            if os.geteuid() != 0:
                sudo_calls = sudo_log.read_text(encoding="utf-8")
                assert "test -f " in sudo_calls
                assert "grep -Eiq " in sudo_calls

            # 5. Unset HOME (and unset SIMBOX_GUEST_STATE_DIR) does not crash under set -u
            env_no_home = _controlled_bash_env(bin_dir)
            env_no_home.pop("HOME", None)
            env_no_home.pop("SIMBOX_GUEST_STATE_DIR", None)
            env_no_home["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")

            proc_no_home_def = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_no_home,
                timeout=15,
                check=False,
            )
            assert proc_no_home_def.returncode == 0, proc_no_home_def.stderr
            assert "ui:dock-no-delay" in proc_no_home_def.stdout

            defaults_log.unlink(missing_ok=True)
            proc_no_home_min = subprocess.run(
                _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_no_home,
                timeout=15,
                check=False,
            )
            assert proc_no_home_min.returncode == 0, proc_no_home_min.stderr
            assert "HOME and SIMBOX_GUEST_STATE_DIR are unset" in proc_no_home_min.stdout
            assert "reduceMotion" not in defaults_log.read_text(encoding="utf-8")

    def test_debloat_script_round2_hardening_under_compat32(self, tmp_path: Path) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        bin_dir = tmp_path / "r2_bin"
        bin_dir.mkdir()
        defaults_log = tmp_path / "r2_defaults.log"
        defaults_mode = tmp_path / "r2_defaults_mode.txt"
        defaults_mode.write_text("normal", encoding="utf-8")

        (bin_dir / "defaults").write_text(
            "#!/bin/sh\n"
            "cat >/dev/null\n"
            f'echo "$*" >> {shlex.quote(str(defaults_log))}\n'
            f'mode="$(cat {shlex.quote(str(defaults_mode))})"\n'
            'if [ "$1" = "read" ]; then\n'
            '  if [ "$mode" = "nonbool" ]; then\n'
            '    if [ "$3" = "reduceMotion" ]; then echo "custom-value"; exit 0; fi\n'
            '    echo "The domain/default pair of ($2, $3) does not exist" >&2\n'
            "    exit 1\n"
            "  fi\n"
            '  if [ "$mode" = "backend_err" ]; then\n'
            '    echo "cfprefsd backend connection interrupted" >&2\n'
            "    exit 1\n"
            "  fi\n"
            '  if [ "$mode" = "empty_err" ]; then\n'
            "    exit 1\n"
            "  fi\n"
            '  if [ "$mode" = "del_unconfirmed" ]; then\n'
            '    echo "cfprefsd backend error" >&2\n'
            "    exit 1\n"
            "  fi\n"
            '  if [ "$mode" = "del_still_present" ]; then\n'
            "    echo 0\n"
            "    exit 0\n"
            "  fi\n"
            '  if [ "$mode" = "del_confirmed_read" ]; then\n'
            '    echo "The domain/default pair of ($2, $3) does not exist" >&2\n'
            "    exit 1\n"
            "  fi\n"
            '  if [ "$3" = "reduceMotion" ]; then echo 1; exit 0; fi\n'
            '  echo "The domain/default pair of ($2, $3) does not exist" >&2\n'
            "  exit 1\n"
            "fi\n"
            'if [ "$1" = "delete" ]; then\n'
            '  if [ "$mode" = "del_unconfirmed" ] || [ "$mode" = "del_still_present" ]; then\n'
            '    echo "cfprefsd temporary failure" >&2\n'
            "    exit 1\n"
            "  fi\n"
            '  if [ "$mode" = "del_confirmed_msg" ]; then\n'
            '    echo "Domain ($2) not found." >&2\n'
            "    exit 1\n"
            "  fi\n"
            '  if [ "$mode" = "del_confirmed_read" ]; then\n'
            '    echo "There is no ($3) default for the ($2) domain." >&2\n'
            "    exit 1\n"
            "  fi\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        for tool in ("mdutil", "pmset", "launchctl", "xcrun"):
            (bin_dir / tool).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (bin_dir / "pgrep").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (bin_dir / "sysctl").write_text("#!/bin/sh\necho 4\n", encoding="utf-8")
        (bin_dir / "sudo").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        for script in bin_dir.iterdir():
            script.chmod(0o755)

        with importlib.resources.as_file(resource) as script_path:
            script_text = script_path.read_text(encoding="utf-8")

            # 1. Non-boolean defaults read and backend/empty read errors fail closed (Item 3)
            for bad_mode in ("nonbool", "backend_err", "empty_err"):
                defaults_mode.write_text(bad_mode, encoding="utf-8")
                defaults_log.unlink(missing_ok=True)
                st_dir = tmp_path / f"state_{bad_mode}"
                env_bad = _controlled_bash_env(bin_dir)
                env_bad["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
                env_bad["SIMBOX_GUEST_STATE_DIR"] = str(st_dir)
                proc_bad = subprocess.run(
                    _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env_bad,
                    timeout=15,
                    check=False,
                )
                assert proc_bad.returncode == 0, proc_bad.stderr
                assert "ui:save-state (failed to read" in proc_bad.stdout
                assert "ui:minimal-ui (skipped" in proc_bad.stdout
                assert not (st_dir / "minimal-ui.state").exists()
                logged = defaults_log.read_text(encoding="utf-8")
                assert "write com.apple.universalaccess reduceMotion" not in logged
                assert "write com.apple.universalaccess reduceTransparency" not in logged
                assert "write NSGlobalDomain NSAutomaticWindowAnimationsEnabled" not in logged

            # 2. Empty, malformed, duplicate-key, or missing-key minimal-ui.state is rejected
            #    before --minimal-ui overrides preferences (Item 4)
            defaults_mode.write_text("normal", encoding="utf-8")
            for idx, bad_payload in enumerate(
                (
                    "",
                    "not-a-kv-line\n",
                    (
                        "reduceMotion=true\n"
                        "reduceMotion=false\n"
                        "reduceTransparency=false\n"
                        "NSAutomaticWindowAnimationsEnabled=__UNSET__\n"
                    ),
                    "reduceMotion=true\nreduceTransparency=false\n",
                )
            ):
                st_dir = tmp_path / f"bad_existing_{idx}"
                st_dir.mkdir()
                st_file = st_dir / "minimal-ui.state"
                st_file.write_text(bad_payload, encoding="utf-8")
                defaults_log.unlink(missing_ok=True)
                env_exist = _controlled_bash_env(bin_dir)
                env_exist["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
                env_exist["SIMBOX_GUEST_STATE_DIR"] = str(st_dir)
                proc_exist = subprocess.run(
                    _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env_exist,
                    timeout=15,
                    check=False,
                )
                assert proc_exist.returncode == 0, proc_exist.stderr
                assert "existing snapshot is invalid or unusable" in proc_exist.stdout
                assert "ui:minimal-ui (skipped" in proc_exist.stdout
                assert st_file.read_text(encoding="utf-8") == bad_payload
                assert "reduceMotion" not in defaults_log.read_text(encoding="utf-8")

            # 3. Atomic no-clobber ln publication: normal succeeds + concurrent winner preserved
            #    while loser cleans up temp file and skips overriding defaults (Item 5)
            real_ln = next((p for p in ("/usr/bin/ln", "/bin/ln") if os.path.exists(p)), None)
            assert real_ln is not None
            ln_log = tmp_path / "r2_ln.log"
            ln_race_flag = tmp_path / "r2_ln_race.txt"
            ln_race_flag.write_text("0", encoding="utf-8")
            winner_payload = (
                "reduceMotion=false\n"
                "reduceTransparency=true\n"
                "NSAutomaticWindowAnimationsEnabled=true\n"
            )
            (bin_dir / "ln").write_text(
                f"#!/bin/sh\n"
                f'echo "$*" >> {shlex.quote(str(ln_log))}\n'
                f'if [ "$(cat {shlex.quote(str(ln_race_flag))})" = "1" ]; then\n'
                f'  for arg in "$@"; do last="$arg"; done\n'
                f'  printf %s {shlex.quote(winner_payload)} > "$last"\n'
                f"fi\n"
                f'exec {shlex.quote(real_ln)} "$@"\n',
                encoding="utf-8",
            )
            (bin_dir / "ln").chmod(0o755)

            ln_ok_dir = tmp_path / "ln_ok_state"
            env_ln_ok = _controlled_bash_env(bin_dir)
            env_ln_ok["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_ln_ok["SIMBOX_GUEST_STATE_DIR"] = str(ln_ok_dir)
            proc_ln_ok = subprocess.run(
                _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_ln_ok,
                timeout=15,
                check=False,
            )
            assert proc_ln_ok.returncode == 0, proc_ln_ok.stderr
            assert "minimal-ui.state" in ln_log.read_text(encoding="utf-8")
            assert [p.name for p in ln_ok_dir.iterdir()] == ["minimal-ui.state"]
            assert ((ln_ok_dir / "minimal-ui.state").stat().st_mode & 0o777) == 0o600

            ln_race_flag.write_text("1", encoding="utf-8")
            ln_race_dir = tmp_path / "ln_race_state"
            defaults_log.unlink(missing_ok=True)
            env_ln_race = _controlled_bash_env(bin_dir)
            env_ln_race["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_ln_race["SIMBOX_GUEST_STATE_DIR"] = str(ln_race_dir)
            proc_ln_race = subprocess.run(
                _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_ln_race,
                timeout=15,
                check=False,
            )
            assert proc_ln_race.returncode == 0, proc_ln_race.stderr
            assert "could not atomically publish" in proc_ln_race.stdout
            assert "ui:minimal-ui (skipped" in proc_ln_race.stdout
            assert [p.name for p in ln_race_dir.iterdir()] == ["minimal-ui.state"]
            assert (ln_race_dir / "minimal-ui.state").read_text(encoding="utf-8") == winner_payload
            assert "write com.apple.universalaccess reduceMotion" not in defaults_log.read_text(
                encoding="utf-8"
            )
            (bin_dir / "ln").unlink()

            # 4. Unconfirmed defaults delete + backend/still-present read preserves snapshot;
            #    confirmed absence succeeds (Item 6)
            valid_state = (
                "reduceMotion=true\n"
                "reduceTransparency=false\n"
                "NSAutomaticWindowAnimationsEnabled=__UNSET__\n"
            )
            for fail_del_mode in ("del_unconfirmed", "del_still_present"):
                defaults_mode.write_text(fail_del_mode, encoding="utf-8")
                st_dir = tmp_path / f"state_{fail_del_mode}"
                st_dir.mkdir()
                st_file = st_dir / "minimal-ui.state"
                st_file.write_text(valid_state, encoding="utf-8")
                env_del = _controlled_bash_env(bin_dir)
                env_del["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
                env_del["SIMBOX_GUEST_STATE_DIR"] = str(st_dir)
                proc_del = subprocess.run(
                    _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env_del,
                    timeout=15,
                    check=False,
                )
                assert proc_del.returncode == 0, proc_del.stderr
                assert "ui:restore-window-anim (defaults delete failed)" in proc_del.stdout
                assert st_file.is_file()
                assert st_file.read_text(encoding="utf-8") == valid_state

            for ok_del_mode in ("del_confirmed_msg", "del_confirmed_read"):
                defaults_mode.write_text(ok_del_mode, encoding="utf-8")
                st_dir = tmp_path / f"state_{ok_del_mode}"
                st_dir.mkdir()
                st_file = st_dir / "minimal-ui.state"
                st_file.write_text(valid_state, encoding="utf-8")
                env_del_ok = _controlled_bash_env(bin_dir)
                env_del_ok["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
                env_del_ok["SIMBOX_GUEST_STATE_DIR"] = str(st_dir)
                proc_del_ok = subprocess.run(
                    _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env_del_ok,
                    timeout=15,
                    check=False,
                )
                assert proc_del_ok.returncode == 0, proc_del_ok.stderr
                assert "ui:restore-window-anim" in proc_del_ok.stdout
                assert "defaults delete failed" not in proc_del_ok.stdout
                assert not st_file.exists()

            # 5. Failed rm -f after restore writes `# simbox: restored` so subsequent plain run
            #    does NOT replay, and later --minimal-ui can replace the marker (Item 7)
            defaults_mode.write_text("normal", encoding="utf-8")
            real_rm = next((p for p in ("/usr/bin/rm", "/bin/rm") if os.path.exists(p)), None)
            assert real_rm is not None
            (bin_dir / "rm").write_text(
                f"#!/bin/sh\n"
                f'for arg in "$@"; do\n'
                f'  case "$arg" in\n'
                f"    */minimal-ui.state) exit 1 ;;\n"
                f"  esac\n"
                f"done\n"
                f'exec {shlex.quote(real_rm)} "$@"\n',
                encoding="utf-8",
            )
            (bin_dir / "rm").chmod(0o755)
            rmfail_dir = tmp_path / "rmfail_state"
            rmfail_dir.mkdir()
            rmfail_file = rmfail_dir / "minimal-ui.state"
            rmfail_file.write_text(valid_state, encoding="utf-8")
            env_rmfail = _controlled_bash_env(bin_dir)
            env_rmfail["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_rmfail["SIMBOX_GUEST_STATE_DIR"] = str(rmfail_dir)

            defaults_log.unlink(missing_ok=True)
            proc_rmfail_1 = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_rmfail,
                timeout=15,
                check=False,
            )
            assert proc_rmfail_1.returncode == 0, proc_rmfail_1.stderr
            assert "restored prefs, but failed to remove" in proc_rmfail_1.stdout
            assert rmfail_file.read_text(encoding="utf-8") == "# simbox: restored\n"

            # Second plain run MUST recognize `# simbox: restored` and NOT replay defaults!
            defaults_log.unlink(missing_ok=True)
            proc_rmfail_2 = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_rmfail,
                timeout=15,
                check=False,
            )
            assert proc_rmfail_2.returncode == 0, proc_rmfail_2.stderr
            replay_calls = defaults_log.read_text(encoding="utf-8")
            assert "reduceMotion" not in replay_calls
            assert "reduceTransparency" not in replay_calls
            assert "NSAutomaticWindowAnimationsEnabled" not in replay_calls
            assert "invalid state file" not in proc_rmfail_2.stdout

            # Also verify --restore-ui marks `# simbox: restored` on rm failure
            rmfail_file.write_text(valid_state, encoding="utf-8")
            proc_restore_ui_rmfail = subprocess.run(
                _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_rmfail,
                timeout=15,
                check=False,
            )
            assert proc_restore_ui_rmfail.returncode == 0, proc_restore_ui_rmfail.stderr
            assert "restored prefs, but failed to remove" in proc_restore_ui_rmfail.stdout
            assert rmfail_file.read_text(encoding="utf-8") == "# simbox: restored\n"

            # Once rm works again, --minimal-ui replaces `# simbox: restored` with a new snapshot
            (bin_dir / "rm").unlink()
            proc_resnapshot = subprocess.run(
                _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_rmfail,
                timeout=15,
                check=False,
            )
            assert proc_resnapshot.returncode == 0, proc_resnapshot.stderr
            resnap_text = rmfail_file.read_text(encoding="utf-8")
            assert "reduceMotion=true\n" in resnap_text
            assert "reduceTransparency=__UNSET__\n" in resnap_text
            assert "NSAutomaticWindowAnimationsEnabled=__UNSET__\n" in resnap_text

            # 6. First-install rollback without `test -e` gate fails honestly when privilege
            #    helper fails after `sshd -t` fails (Item 2), plus lockdir (Item 8) and
            #    `sshd -T` effective MaxSessions check (Item 9)
            sshd_bin_dir = tmp_path / "r2_sshd_bin"
            sshd_bin_dir.mkdir()
            for tool in ("defaults", "mdutil", "pmset", "launchctl", "xcrun"):
                (sshd_bin_dir / tool).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (sshd_bin_dir / "pgrep").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            (sshd_bin_dir / "sysctl").write_text("#!/bin/sh\necho 4\n", encoding="utf-8")
            sshd_behavior = tmp_path / "r2_sshd_behavior.txt"
            sshd_behavior.write_text("t_fail", encoding="utf-8")
            (sshd_bin_dir / "sshd").write_text(
                "#!/bin/sh\n"
                "cat >/dev/null\n"
                f'beh="$(cat {shlex.quote(str(sshd_behavior))})"\n'
                'if [ "$1" = "-t" ]; then\n'
                '  if [ "$beh" = "t_fail" ]; then exit 1; fi\n'
                "  exit 0\n"
                "fi\n"
                'if [ "$1" = "-T" ]; then\n'
                '  if [ "$beh" = "override_low" ]; then\n'
                '    printf "port 22\\nmaxsessions 1\\n"\n'
                "    exit 0\n"
                "  fi\n"
                '  if [ "$beh" = "effective_32" ]; then\n'
                '    printf "port 22\\nMaxSessions 32\\n"\n'
                "    exit 0\n"
                "  fi\n"
                "  exit 1\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            sudo_fail_after_mv = tmp_path / "r2_sudo_fail_rm.txt"
            sudo_fail_after_mv.write_text("1", encoding="utf-8")
            sudo_cmd_log = tmp_path / "r2_sudo_cmds.log"
            (sshd_bin_dir / "sudo").write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "-n" ]; then shift; fi\n'
                f'echo "$*" >> {shlex.quote(str(sudo_cmd_log))}\n'
                f'if [ "$(cat {shlex.quote(str(sudo_fail_after_mv))})" = "1" ]; then\n'
                '  if [ "$1" = "test" ] || [ "$1" = "rm" ]; then\n'
                '    for a in "$@"; do\n'
                '      case "$a" in\n'
                '        */99-simbox.conf) if [ "$1" = "rm" ]; then exit 1; fi ;;\n'
                "      esac\n"
                "    done\n"
                "  fi\n"
                "fi\n"
                'exec "$@"\n',
                encoding="utf-8",
            )
            for script in sshd_bin_dir.iterdir():
                script.chmod(0o755)

            etc_ssh = tmp_path / "r2_etc_ssh"
            sshd_conf_d = etc_ssh / "sshd_config.d"
            sshd_conf_d.mkdir(parents=True)
            (etc_ssh / "sshd_config").write_text(
                "Include /etc/ssh/sshd_config.d/*.conf\n", encoding="utf-8"
            )
            conf_file = sshd_conf_d / "99-simbox.conf"

            env_sshd = _controlled_bash_env(sshd_bin_dir)
            env_sshd["SIMBOX_SSHD_ETC_DIR"] = str(etc_ssh)
            env_sshd["SIMBOX_GUEST_STATE_DIR"] = str(tmp_path / "r2_sshd_state")

            # 6a. First-install rollback calls rm -f directly without test -e gate;
            #     even when sudo fails on rm (or would fail on test -e), it reports failure
            if os.geteuid() != 0:
                proc_no_gate = subprocess.run(
                    _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env_sshd,
                    timeout=15,
                    check=False,
                )
                assert proc_no_gate.returncode == 0, proc_no_gate.stderr
                assert "rollback failed; could not remove" in proc_no_gate.stdout
                assert "rolled back" not in proc_no_gate.stdout
                assert "warning: sshd rollback failed" in proc_no_gate.stderr
                assert not (sshd_conf_d / ".99-simbox.lock.d").exists()
                # Confirm rm -f ran directly and no `test -e .../99-simbox.conf` ran after sshd -t
                sudo_lines = sudo_cmd_log.read_text(encoding="utf-8").splitlines()
                sshd_t_idx = next(i for i, ln in enumerate(sudo_lines) if " -t -f " in ln)
                post_t_lines = sudo_lines[sshd_t_idx + 1 :]
                assert any(ln.startswith("rm -f -- ") for ln in post_t_lines)
                assert not any(
                    ln.startswith("test -e ") and "99-simbox.conf" in ln for ln in post_t_lines
                )
                conf_file.unlink(missing_ok=True)

            # 6b. Concurrent lockdir skips safely without modifying drop-in or lock (Item 8)
            sudo_fail_after_mv.write_text("0", encoding="utf-8")
            sshd_behavior.write_text("effective_32", encoding="utf-8")
            lock_dir = sshd_conf_d / ".99-simbox.lock.d"
            lock_dir.mkdir()
            proc_locked = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_sshd,
                timeout=15,
                check=False,
            )
            assert proc_locked.returncode == 0, proc_locked.stderr
            assert "another simbox sshd update is in progress" in proc_locked.stdout
            assert not conf_file.exists()
            assert lock_dir.is_dir()
            lock_dir.rmdir()

            # 6c. sshd -T reporting effective MaxSessions < 32 marks SKIPPED overridden (Item 9)
            sshd_behavior.write_text("override_low", encoding="utf-8")
            proc_overridden = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_sshd,
                timeout=15,
                check=False,
            )
            assert proc_overridden.returncode == 0, proc_overridden.stderr
            assert (
                "sshd:multiplexing (overridden by sshd_config: effective MaxSessions=1)"
                in proc_overridden.stdout
            )
            assert "  + sshd:multiplexing" not in proc_overridden.stdout
            assert conf_file.is_file()
            assert not lock_dir.exists()

            # 6d. sshd -T reporting effective MaxSessions >= 32 marks APPLIED cleanly
            sshd_behavior.write_text("effective_32", encoding="utf-8")
            proc_eff_ok = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_sshd,
                timeout=15,
                check=False,
            )
            assert proc_eff_ok.returncode == 0, proc_eff_ok.stderr
            assert "  + sshd:multiplexing" in proc_eff_ok.stdout
            assert "overridden by sshd_config" not in proc_eff_ok.stdout
            assert not lock_dir.exists()

    def test_debloat_script_round3_hardening_under_compat32(self, tmp_path: Path) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        bin_dir = tmp_path / "r3_bin"
        bin_dir.mkdir()
        defaults_log = tmp_path / "r3_defaults.log"
        defaults_mode = tmp_path / "r3_defaults_mode.txt"
        defaults_mode.write_text("unrelated_err", encoding="utf-8")
        sshd_log = tmp_path / "r3_sshd.log"
        sshd_mode = tmp_path / "r3_sshd_mode.txt"
        sshd_mode.write_text("max0", encoding="utf-8")

        (bin_dir / "defaults").write_text(
            "#!/bin/sh\n"
            "cat >/dev/null\n"
            f'echo "$*" >> {shlex.quote(str(defaults_log))}\n'
            f'mode="$(cat {shlex.quote(str(defaults_mode))})"\n'
            'if [ "$1" = "read" ]; then\n'
            '  if [ "$mode" = "unrelated_err" ]; then\n'
            '    echo "No such file or directory; does not exist" >&2\n'
            "    exit 1\n"
            "  fi\n"
            '  if [ "$mode" = "block_for_sigterm" ]; then\n'
            f"    echo ready > {shlex.quote(str(tmp_path / 'ui_sig.tmp'))}\n"
            f"    mv -f {shlex.quote(str(tmp_path / 'ui_sig.tmp'))} "
            f"{shlex.quote(str(tmp_path / 'ui_sig.ready'))}\n"
            "    sleep 30\n"
            "  fi\n"
            "  echo 0\n"
            "  exit 0\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        for tool in ("mdutil", "pmset", "launchctl", "xcrun"):
            (bin_dir / tool).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (bin_dir / "pgrep").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (bin_dir / "sysctl").write_text("#!/bin/sh\necho 4\n", encoding="utf-8")
        (bin_dir / "sudo").write_text(
            '#!/bin/sh\nif [ "$1" = "-n" ]; then shift; fi\nexec "$@"\n',
            encoding="utf-8",
        )
        (bin_dir / "sshd").write_text(
            "#!/bin/sh\n"
            "cat >/dev/null\n"
            f'echo "$*" >> {shlex.quote(str(sshd_log))}\n'
            f'mode="$(cat {shlex.quote(str(sshd_mode))})"\n'
            'if [ "$1" = "-t" ]; then exit 0; fi\n'
            'if [ "$1" = "-T" ]; then\n'
            '  if [ "$mode" = "max0" ]; then\n'
            '    printf "port 22\\nmaxsessions 0\\n"\n'
            "    exit 0\n"
            "  fi\n"
            '  printf "port 22\\nmaxsessions 32\\n"\n'
            "  exit 0\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        # Stub `id` so `id -u` returns non-root uid while `id -un` fails, exercising $USER fallback
        (bin_dir / "id").write_text(
            '#!/bin/sh\nif [ "$1" = "-u" ]; then echo 501; exit 0; fi\nexit 1\n',
            encoding="utf-8",
        )
        for script in bin_dir.iterdir():
            script.chmod(0o755)

        etc_ssh = tmp_path / "r3_etc_ssh"
        sshd_conf_d = etc_ssh / "sshd_config.d"
        sshd_conf_d.mkdir(parents=True)
        (etc_ssh / "sshd_config").write_text(
            "Include /etc/ssh/sshd_config.d/*.conf\n", encoding="utf-8"
        )

        with importlib.resources.as_file(resource) as script_path:
            script_text = script_path.read_text(encoding="utf-8")

            # 1. `maxsessions 0` is reported as overridden (effective MaxSessions=0),
            #    unsanitized $USER is sanitized to "simbox" for `sshd -T -C`, and
            #    unrelated "No such file or directory; does not exist" fails closed!
            unrelated_state_dir = tmp_path / "r3_unrelated_state"
            env_r3 = _controlled_bash_env(bin_dir)
            env_r3["SIMBOX_SSHD_ETC_DIR"] = str(etc_ssh)
            env_r3["SIMBOX_GUEST_STATE_DIR"] = str(unrelated_state_dir)
            env_r3["USER"] = "alice,host=evil"
            proc_r3 = subprocess.run(
                _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_r3,
                timeout=15,
                check=False,
            )
            assert proc_r3.returncode == 0, proc_r3.stderr
            assert (
                "sshd:multiplexing (overridden by sshd_config: effective MaxSessions=0)"
                in proc_r3.stdout
            )
            assert "  + sshd:multiplexing" not in proc_r3.stdout
            assert "-C user=simbox,host=localhost,addr=127.0.0.1" in sshd_log.read_text(
                encoding="utf-8"
            )
            assert "alice,host=evil" not in sshd_log.read_text(encoding="utf-8")
            assert "ui:save-state (failed to read reduceMotion preference)" in proc_r3.stdout
            assert "ui:minimal-ui (skipped" in proc_r3.stdout
            assert not (unrelated_state_dir / "minimal-ui.state").exists()
            assert not (unrelated_state_dir / ".minimal-ui.lock.d").exists()
            assert "write com.apple.universalaccess reduceMotion" not in defaults_log.read_text(
                encoding="utf-8"
            )

            # 2. Trailing slash on SIMBOX_GUEST_STATE_DIR pointing to a symlink is rejected
            defaults_mode.write_text("ok", encoding="utf-8")
            real_target = tmp_path / "r3_real_target"
            real_target.mkdir()
            sentinel = real_target / "minimal-ui.state"
            sentinel_body = (
                "reduceMotion=true\n"
                "reduceTransparency=false\n"
                "NSAutomaticWindowAnimationsEnabled=true\n"
            )
            sentinel.write_text(sentinel_body, encoding="utf-8")
            sym_state = tmp_path / "r3_sym_state"
            sym_state.symlink_to(real_target)

            env_slash = _controlled_bash_env(bin_dir)
            env_slash["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_slash["SIMBOX_GUEST_STATE_DIR"] = f"{sym_state}///"

            for extra_args, expected_msg in (
                (["--minimal-ui", "--no-sim-tune"], "is a symlink or non-directory"),
                (["--no-sim-tune"], "is a symlink or non-directory"),
                (["--restore-ui", "--no-sim-tune"], "is a symlink or non-directory"),
            ):
                proc_slash = subprocess.run(
                    _bash_compat32_argv("-s", "--", *extra_args),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env_slash,
                    timeout=15,
                    check=False,
                )
                assert proc_slash.returncode == 0, proc_slash.stderr
                assert expected_msg in proc_slash.stdout
                assert "  + ui:restore-motion" not in proc_slash.stdout
                assert sentinel.read_text(encoding="utf-8") == sentinel_body
                assert not (real_target / ".minimal-ui.lock.d").exists()

            # 3. Concurrent `.minimal-ui.lock.d` contention skips safely across --minimal-ui,
            #    default restore, and --restore-ui without modifying state or removing lock
            lock_state_dir = tmp_path / "r3_locked_state"
            lock_state_dir.mkdir()
            ui_lock = lock_state_dir / ".minimal-ui.lock.d"
            ui_lock.mkdir()
            locked_state_file = lock_state_dir / "minimal-ui.state"
            locked_state_file.write_text("# simbox: restored\n", encoding="utf-8")

            env_ui_lock = _controlled_bash_env(bin_dir)
            env_ui_lock["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_ui_lock["SIMBOX_GUEST_STATE_DIR"] = str(lock_state_dir)

            defaults_log.unlink(missing_ok=True)
            proc_lock_min = subprocess.run(
                _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_ui_lock,
                timeout=15,
                check=False,
            )
            assert proc_lock_min.returncode == 0, proc_lock_min.stderr
            assert "ui:save-state (concurrent ui state update in progress)" in proc_lock_min.stdout
            assert "ui:minimal-ui (skipped" in proc_lock_min.stdout
            assert ui_lock.is_dir()
            assert locked_state_file.read_text(encoding="utf-8") == "# simbox: restored\n"
            assert "reduceMotion" not in defaults_log.read_text(encoding="utf-8")

            locked_state_file.write_text(sentinel_body, encoding="utf-8")
            defaults_log.unlink(missing_ok=True)
            proc_lock_def = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_ui_lock,
                timeout=15,
                check=False,
            )
            assert proc_lock_def.returncode == 0, proc_lock_def.stderr
            assert (
                "ui:restore-state (concurrent ui state update in progress)" in proc_lock_def.stdout
            )
            assert ui_lock.is_dir()
            assert locked_state_file.read_text(encoding="utf-8") == sentinel_body
            assert "reduceMotion" not in defaults_log.read_text(encoding="utf-8")

            defaults_log.unlink(missing_ok=True)
            proc_lock_restore = subprocess.run(
                _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_ui_lock,
                timeout=15,
                check=False,
            )
            assert proc_lock_restore.returncode == 0, proc_lock_restore.stderr
            assert (
                "ui:restore-ui (concurrent ui state update in progress)" in proc_lock_restore.stdout
            )
            assert ui_lock.is_dir()
            assert locked_state_file.read_text(encoding="utf-8") == sentinel_body
            assert "reduceMotion" not in defaults_log.read_text(encoding="utf-8")
            ui_lock.rmdir()

            # 4. SIGTERM while holding `.minimal-ui.lock.d` cleans up UI_STATE_LOCK_DIR via trap
            defaults_mode.write_text("block_for_sigterm", encoding="utf-8")
            sig_state_dir = tmp_path / "r3_sig_state"
            sig_ready = tmp_path / "ui_sig.ready"
            env_ui_sig = _controlled_bash_env(bin_dir)
            env_ui_sig["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_ui_sig["SIMBOX_GUEST_STATE_DIR"] = str(sig_state_dir)
            proc_ui_sig = subprocess.Popen(
                _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env_ui_sig,
                start_new_session=True,
            )
            try:
                assert proc_ui_sig.stdin is not None
                proc_ui_sig.stdin.write(script_text)
                proc_ui_sig.stdin.close()
                deadline = time.monotonic() + 10.0
                while not sig_ready.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                assert sig_ready.exists(), "defaults stub did not reach locked read step"
                assert (sig_state_dir / ".minimal-ui.lock.d").is_dir()
                os.killpg(proc_ui_sig.pid, signal.SIGTERM)
                proc_ui_sig.wait(timeout=10.0)
            finally:
                if proc_ui_sig.poll() is None:
                    with contextlib.suppress(OSError):
                        os.killpg(proc_ui_sig.pid, signal.SIGKILL)
                    proc_ui_sig.wait(timeout=5.0)
                if proc_ui_sig.stdout is not None:
                    proc_ui_sig.stdout.close()
                if proc_ui_sig.stderr is not None:
                    proc_ui_sig.stderr.close()

            assert proc_ui_sig.returncode == 143
            assert not (sig_state_dir / ".minimal-ui.lock.d").exists()

            # 5. Failed `rmdir` on SSHD_LOCK_DIR prints warning to stderr
            defaults_mode.write_text("ok", encoding="utf-8")
            sshd_mode.write_text("ok", encoding="utf-8")
            real_rmdir = next(
                (p for p in ("/usr/bin/rmdir", "/bin/rmdir") if os.path.exists(p)), None
            )
            assert real_rmdir is not None
            (bin_dir / "rmdir").write_text(
                "#!/bin/sh\n"
                'for arg in "$@"; do\n'
                '  case "$arg" in\n'
                "    */.99-simbox.lock.d) exit 1 ;;\n"
                "  esac\n"
                "done\n"
                f'exec {shlex.quote(real_rmdir)} "$@"\n',
                encoding="utf-8",
            )
            (bin_dir / "rmdir").chmod(0o755)
            proc_rmdir_warn = subprocess.run(
                _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_r3,
                timeout=15,
                check=False,
            )
            assert proc_rmdir_warn.returncode == 0
            assert "warning: failed to remove sshd lock directory:" in proc_rmdir_warn.stderr
            (sshd_conf_d / ".99-simbox.lock.d").rmdir()
            (bin_dir / "rmdir").unlink()

            # 6. UI_STATE_LOCK_DIR stays held across all three --minimal-ui defaults writes
            lock_check_dir = tmp_path / "r3_lock_held_state"
            lock_observed_log = tmp_path / "r3_lock_observed.log"
            (bin_dir / "defaults").write_text(
                "#!/bin/sh\n"
                "cat >/dev/null\n"
                'if [ "$1" = "read" ]; then echo 0; exit 0; fi\n'
                'if [ "$1" = "write" ]; then\n'
                '  case "$3" in\n'
                "    reduceMotion|reduceTransparency|NSAutomaticWindowAnimationsEnabled)\n"
                f"      if [ -d {shlex.quote(str(lock_check_dir / '.minimal-ui.lock.d'))} ]; then\n"
                f'        echo "${{3}}:LOCK_HELD" >> {shlex.quote(str(lock_observed_log))}\n'
                "      else\n"
                f'        echo "${{3}}:LOCK_MISSING" >> {shlex.quote(str(lock_observed_log))}\n'
                "      fi\n"
                "      ;;\n"
                "  esac\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            (bin_dir / "defaults").chmod(0o755)
            env_lock_held = dict(env_r3)
            env_lock_held["SIMBOX_GUEST_STATE_DIR"] = str(lock_check_dir)
            for _ in range(2):
                proc_lh = subprocess.run(
                    _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env_lock_held,
                    timeout=15,
                    check=False,
                )
                assert proc_lh.returncode == 0, proc_lh.stderr
                assert "  + ui:reduce-motion" in proc_lh.stdout
                assert not (lock_check_dir / ".minimal-ui.lock.d").exists()
            assert lock_observed_log.read_text(encoding="utf-8").splitlines() == [
                "reduceMotion:LOCK_HELD",
                "reduceTransparency:LOCK_HELD",
                "NSAutomaticWindowAnimationsEnabled:LOCK_HELD",
                "reduceMotion:LOCK_HELD",
                "reduceTransparency:LOCK_HELD",
                "NSAutomaticWindowAnimationsEnabled:LOCK_HELD",
            ]

    def test_debloat_script_round4_hardening_under_compat32(self, tmp_path: Path) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        bin_dir = tmp_path / "r4_bin"
        bin_dir.mkdir()
        defaults_log = tmp_path / "r4_defaults.log"
        lock_check_path_file = tmp_path / "r4_lock_check_path.txt"
        lock_check_path_file.write_text("", encoding="utf-8")
        lock_obs_log = tmp_path / "r4_lock_obs.log"
        sshd_mode_file = tmp_path / "r4_sshd_mode.txt"
        sshd_mode_file.write_text("ok_32", encoding="utf-8")

        (bin_dir / "defaults").write_text(
            "#!/bin/sh\n"
            "cat >/dev/null\n"
            f'echo "$*" >> {shlex.quote(str(defaults_log))}\n'
            'if [ "$1" = "read" ]; then echo 0; exit 0; fi\n'
            'if [ "$1" = "write" ]; then\n'
            f'  lk="$(cat {shlex.quote(str(lock_check_path_file))})"\n'
            '  if [ -n "$lk" ]; then\n'
            '    case "$3" in\n'
            "      reduceMotion|reduceTransparency|NSAutomaticWindowAnimationsEnabled)\n"
            '        if [ -d "$lk" ]; then\n'
            f'          echo "${{3}}:LOCK_HELD" >> {shlex.quote(str(lock_obs_log))}\n'
            "        else\n"
            f'          echo "${{3}}:LOCK_MISSING" >> {shlex.quote(str(lock_obs_log))}\n'
            "        fi\n"
            "        ;;\n"
            "    esac\n"
            "  fi\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        for tool in ("mdutil", "pmset", "launchctl", "xcrun"):
            (bin_dir / tool).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (bin_dir / "pgrep").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (bin_dir / "sysctl").write_text("#!/bin/sh\necho 4\n", encoding="utf-8")
        (bin_dir / "sudo").write_text(
            '#!/bin/sh\nif [ "$1" = "-n" ]; then shift; fi\nexec "$@"\n',
            encoding="utf-8",
        )
        (bin_dir / "sshd").write_text(
            "#!/bin/sh\n"
            "cat >/dev/null\n"
            f'mode="$(cat {shlex.quote(str(sshd_mode_file))})"\n'
            'if [ "$1" = "-t" ]; then exit 0; fi\n'
            'if [ "$1" = "-T" ]; then\n'
            '  if [ "$mode" = "T_fail" ]; then exit 1; fi\n'
            '  if [ "$mode" = "T_omit_max" ]; then\n'
            '    printf "port 22\\npermitrootlogin no\\n"\n'
            "    exit 0\n"
            "  fi\n"
            '  printf "port 22\\nmaxsessions 32\\n"\n'
            "  exit 0\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        for script in bin_dir.iterdir():
            script.chmod(0o755)

        with importlib.resources.as_file(resource) as script_path:
            script_text = script_path.read_text(encoding="utf-8")

            # 1. Existing 0755 SIMBOX_GUEST_STATE_DIR keeps 0755 permissions after --minimal-ui
            #    (and after a locked/failed run), while newly created STATE_DIR gets 0700.
            existing_state_dir = tmp_path / "r4_existing_0755"
            existing_state_dir.mkdir(mode=0o755)
            existing_state_dir.chmod(0o755)
            env_perm = _controlled_bash_env(bin_dir)
            env_perm["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_perm["SIMBOX_GUEST_STATE_DIR"] = str(existing_state_dir)

            proc_exist_0755 = subprocess.run(
                _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_perm,
                timeout=15,
                check=False,
            )
            assert proc_exist_0755.returncode == 0, proc_exist_0755.stderr
            assert (existing_state_dir.stat().st_mode & 0o777) == 0o755
            assert (existing_state_dir / "minimal-ui.state").is_file()

            # Existing 0755 dir also stays 0755 when lock acquisition fails
            (existing_state_dir / ".minimal-ui.lock.d").mkdir()
            proc_exist_locked = subprocess.run(
                _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_perm,
                timeout=15,
                check=False,
            )
            assert proc_exist_locked.returncode == 0, proc_exist_locked.stderr
            assert (existing_state_dir.stat().st_mode & 0o777) == 0o755
            (existing_state_dir / ".minimal-ui.lock.d").rmdir()

            # Newly created STATE_DIR gets mode 0700
            new_state_dir = tmp_path / "r4_new_0700"
            env_new = _controlled_bash_env(bin_dir)
            env_new["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_new["SIMBOX_GUEST_STATE_DIR"] = str(new_state_dir)
            proc_new_0700 = subprocess.run(
                _bash_compat32_argv("-s", "--", "--minimal-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_new,
                timeout=15,
                check=False,
            )
            assert proc_new_0700.returncode == 0, proc_new_0700.stderr
            assert new_state_dir.is_dir()
            assert (new_state_dir.stat().st_mode & 0o777) == 0o700

            # 2. --restore-ui on absent STATE_DIR creates dir (0700), holds .minimal-ui.lock.d
            #    across all 3 defaults writes, and skips writes when STATE_DIR is non-writable,
            #    unset, or already locked.
            restore_absent_dir = tmp_path / "r4_restore_absent"
            lock_check_path_file.write_text(
                str(restore_absent_dir / ".minimal-ui.lock.d"), encoding="utf-8"
            )
            lock_obs_log.unlink(missing_ok=True)
            env_ra = _controlled_bash_env(bin_dir)
            env_ra["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_ra["SIMBOX_GUEST_STATE_DIR"] = str(restore_absent_dir)
            proc_ra = subprocess.run(
                _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_ra,
                timeout=15,
                check=False,
            )
            assert proc_ra.returncode == 0, proc_ra.stderr
            assert restore_absent_dir.is_dir()
            assert (restore_absent_dir.stat().st_mode & 0o777) == 0o700
            assert not (restore_absent_dir / ".minimal-ui.lock.d").exists()
            assert "  + ui:restore-motion" in proc_ra.stdout
            assert "  + ui:restore-transparency" in proc_ra.stdout
            assert "  + ui:restore-window-anim" in proc_ra.stdout
            assert lock_obs_log.read_text(encoding="utf-8").splitlines() == [
                "reduceMotion:LOCK_HELD",
                "reduceTransparency:LOCK_HELD",
                "NSAutomaticWindowAnimationsEnabled:LOCK_HELD",
            ]
            lock_check_path_file.write_text("", encoding="utf-8")

            # Existing lock blocks --restore-ui writes and leaves lock intact
            existing_lock = restore_absent_dir / ".minimal-ui.lock.d"
            existing_lock.mkdir()
            defaults_log.unlink(missing_ok=True)
            proc_ra_locked = subprocess.run(
                _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_ra,
                timeout=15,
                check=False,
            )
            assert proc_ra_locked.returncode == 0, proc_ra_locked.stderr
            assert "ui:restore-ui (concurrent ui state update in progress)" in proc_ra_locked.stdout
            assert existing_lock.is_dir()
            locked_calls = defaults_log.read_text(encoding="utf-8")
            assert "reduceMotion" not in locked_calls
            assert "reduceTransparency" not in locked_calls
            assert "NSAutomaticWindowAnimationsEnabled" not in locked_calls
            existing_lock.rmdir()

            # Non-writable STATE_DIR (no existing lock) causes --restore-ui to skip writes
            if os.geteuid() != 0:
                ro_state_dir = tmp_path / "r4_restore_ro"
                ro_state_dir.mkdir(mode=0o755)
                ro_state_dir.chmod(0o500)
                env_ro = _controlled_bash_env(bin_dir)
                env_ro["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
                env_ro["SIMBOX_GUEST_STATE_DIR"] = str(ro_state_dir)
                defaults_log.unlink(missing_ok=True)
                try:
                    proc_ro = subprocess.run(
                        _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                        input=script_text,
                        capture_output=True,
                        text=True,
                        env=env_ro,
                        timeout=15,
                        check=False,
                    )
                finally:
                    ro_state_dir.chmod(0o700)
                assert proc_ro.returncode == 0, proc_ro.stderr
                assert f"ui:restore-ui (could not lock {ro_state_dir})" in proc_ro.stdout
                ro_calls = defaults_log.read_text(encoding="utf-8")
                assert "reduceMotion" not in ro_calls
                assert "reduceTransparency" not in ro_calls
                assert "NSAutomaticWindowAnimationsEnabled" not in ro_calls

            # Unset HOME & SIMBOX_GUEST_STATE_DIR skips --restore-ui writes cleanly
            env_unset = _controlled_bash_env(bin_dir)
            env_unset.pop("HOME", None)
            env_unset.pop("SIMBOX_GUEST_STATE_DIR", None)
            env_unset["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            defaults_log.unlink(missing_ok=True)
            proc_unset_restore = subprocess.run(
                _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_unset,
                timeout=15,
                check=False,
            )
            assert proc_unset_restore.returncode == 0, proc_unset_restore.stderr
            assert (
                "ui:restore-ui (HOME and SIMBOX_GUEST_STATE_DIR are unset)"
                in proc_unset_restore.stdout
            )
            unset_calls = defaults_log.read_text(encoding="utf-8")
            assert "reduceMotion" not in unset_calls
            assert "reduceTransparency" not in unset_calls
            assert "NSAutomaticWindowAnimationsEnabled" not in unset_calls

            # 3. sshd -T failure or omitted maxsessions keeps 99-simbox.conf installed
            #    and reports unverified in SKIPPED (not APPLIED).
            etc_ssh = tmp_path / "r4_etc_ssh"
            sshd_conf_d = etc_ssh / "sshd_config.d"
            sshd_conf_d.mkdir(parents=True)
            (etc_ssh / "sshd_config").write_text(
                "Include /etc/ssh/sshd_config.d/*.conf\n", encoding="utf-8"
            )
            conf_file = sshd_conf_d / "99-simbox.conf"
            env_sshd = _controlled_bash_env(bin_dir)
            env_sshd["SIMBOX_SSHD_ETC_DIR"] = str(etc_ssh)
            env_sshd["SIMBOX_GUEST_STATE_DIR"] = str(tmp_path / "r4_sshd_state")

            for bad_t_mode in ("T_fail", "T_omit_max"):
                conf_file.unlink(missing_ok=True)
                sshd_mode_file.write_text(bad_t_mode, encoding="utf-8")
                proc_unverified = subprocess.run(
                    _bash_compat32_argv("-s", "--", "--no-sim-tune"),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env_sshd,
                    timeout=15,
                    check=False,
                )
                assert proc_unverified.returncode == 0, proc_unverified.stderr
                assert conf_file.is_file()
                assert "MaxSessions 32" in conf_file.read_text(encoding="utf-8")
                assert (
                    "sshd:multiplexing (installed and syntax-valid, "
                    "but effective MaxSessions could not be verified)"
                ) in proc_unverified.stdout
                assert "  + sshd:multiplexing" not in proc_unverified.stdout
                assert not (sshd_conf_d / ".99-simbox.lock.d").exists()

            # 4. SIGTERM arriving during mkdir acquisition cleans up a newly created lock
            #    directory and exits 143, and NEVER deletes a pre-existing lock when mkdir fails.
            real_mkdir = next(
                (p for p in ("/usr/bin/mkdir", "/bin/mkdir") if os.path.exists(p)), None
            )
            assert real_mkdir is not None
            mkdir_ready = tmp_path / "r4_mkdir.ready"
            mkdir_ready_tmp = tmp_path / "r4_mkdir.ready.tmp"
            mkdir_go = tmp_path / "r4_mkdir.go"
            mkdir_go_tmp = tmp_path / "r4_mkdir.go.tmp"
            (bin_dir / "mkdir").write_text(
                "#!/bin/sh\n"
                "is_lock=0\n"
                'for arg in "$@"; do\n'
                '  case "$arg" in\n'
                "    */.minimal-ui.lock.d|*/.99-simbox.lock.d) is_lock=1 ;;\n"
                "  esac\n"
                "done\n"
                'if [ "$is_lock" -eq 1 ]; then\n'
                f'  {shlex.quote(real_mkdir)} "$@"\n'
                "  rc=$?\n"
                f"  echo ready > {shlex.quote(str(mkdir_ready_tmp))}\n"
                f"  mv -f {shlex.quote(str(mkdir_ready_tmp))} {shlex.quote(str(mkdir_ready))}\n"
                "  i=0\n"
                f'  while [ ! -f {shlex.quote(str(mkdir_go))} ] && [ "$i" -lt 250 ]; do\n'
                "    sleep 0.02\n"
                "    i=$((i + 1))\n"
                "  done\n"
                '  exit "$rc"\n'
                "fi\n"
                f'exec {shlex.quote(real_mkdir)} "$@"\n',
                encoding="utf-8",
            )
            (bin_dir / "mkdir").chmod(0o755)

            def _run_sigterm_during_mkdir(
                extra_args: list[str], env_map: dict[str, str], lock_path: Path
            ) -> int:
                mkdir_ready.unlink(missing_ok=True)
                mkdir_go.unlink(missing_ok=True)
                proc = subprocess.Popen(
                    _bash_compat32_argv("-s", "--", *extra_args),
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=env_map,
                    start_new_session=True,
                )
                try:
                    assert proc.stdin is not None
                    proc.stdin.write(script_text)
                    proc.stdin.close()
                    deadline = time.monotonic() + 10.0
                    while not mkdir_ready.exists() and time.monotonic() < deadline:
                        time.sleep(0.02)
                    assert mkdir_ready.exists(), f"mkdir stub never reached lock {lock_path}"
                    assert lock_path.is_dir()
                    # Deliver SIGTERM to bash while mkdir is still finishing.
                    os.kill(proc.pid, signal.SIGTERM)
                    mkdir_go_tmp.write_text("go", encoding="utf-8")
                    mkdir_go_tmp.replace(mkdir_go)
                    return proc.wait(timeout=10.0)
                finally:
                    if proc.poll() is None:
                        with contextlib.suppress(OSError):
                            os.killpg(proc.pid, signal.SIGKILL)
                        proc.wait(timeout=5.0)
                    if proc.stdout is not None:
                        proc.stdout.close()
                    if proc.stderr is not None:
                        proc.stderr.close()

            # 4a. Newly created UI lock (both --minimal-ui and --restore-ui) cleaned up on SIGTERM
            for ui_flag, dirname in (
                ("--minimal-ui", "r4_sig_mkdir_min"),
                ("--restore-ui", "r4_sig_mkdir_restore"),
            ):
                sig_dir = tmp_path / dirname
                sig_lock = sig_dir / ".minimal-ui.lock.d"
                env_sig_ui = _controlled_bash_env(bin_dir)
                env_sig_ui["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
                env_sig_ui["SIMBOX_GUEST_STATE_DIR"] = str(sig_dir)
                rc = _run_sigterm_during_mkdir([ui_flag, "--no-sim-tune"], env_sig_ui, sig_lock)
                assert rc == 143
                assert not sig_lock.exists()

            # 4b. Pre-existing UI lock is NOT deleted when mkdir fails and SIGTERM arrives
            pre_ui_dir = tmp_path / "r4_sig_mkdir_pre_ui"
            pre_ui_dir.mkdir()
            pre_ui_lock = pre_ui_dir / ".minimal-ui.lock.d"
            pre_ui_lock.mkdir()
            env_pre_ui = _controlled_bash_env(bin_dir)
            env_pre_ui["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_pre_ui["SIMBOX_GUEST_STATE_DIR"] = str(pre_ui_dir)
            rc_pre_ui = _run_sigterm_during_mkdir(
                ["--minimal-ui", "--no-sim-tune"], env_pre_ui, pre_ui_lock
            )
            assert rc_pre_ui == 143
            assert pre_ui_lock.is_dir()
            pre_ui_lock.rmdir()

            # 4c. Newly created sshd lock cleaned up on SIGTERM; pre-existing sshd lock preserved
            sshd_mode_file.write_text("ok_32", encoding="utf-8")
            sshd_lock = sshd_conf_d / ".99-simbox.lock.d"
            rc_sshd_new = _run_sigterm_during_mkdir(["--no-sim-tune"], env_sshd, sshd_lock)
            assert rc_sshd_new == 143
            assert not sshd_lock.exists()

            sshd_lock.mkdir()
            rc_sshd_pre = _run_sigterm_during_mkdir(["--no-sim-tune"], env_sshd, sshd_lock)
            assert rc_sshd_pre == 143
            assert sshd_lock.is_dir()
            sshd_lock.rmdir()
            (bin_dir / "mkdir").unlink()

            # 5. Nested absent STATE_DIR is created with mode 0700 via umask 077 + plain mkdir
            #    (not chmod / mkdir -m) even under restrictive umask 0400 or umask 022.
            chmod_stub = bin_dir / "chmod"
            chmod_stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            chmod_stub.chmod(0o755)
            try:
                (tmp_path / "r4_nested_0400").mkdir()
                for test_umask, subdir in (("022", "r4_nested_022"), ("0400", "r4_nested_0400")):
                    nested_state_dir = tmp_path / subdir / "simbox_state"
                    env_nested = _controlled_bash_env(bin_dir)
                    env_nested["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
                    env_nested["SIMBOX_GUEST_STATE_DIR"] = str(nested_state_dir)
                    proc_nested = subprocess.run(
                        _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                        input=f"umask {test_umask}\n{script_text}",
                        capture_output=True,
                        text=True,
                        env=env_nested,
                        timeout=15,
                        check=False,
                    )
                    assert proc_nested.returncode == 0, proc_nested.stderr
                    assert nested_state_dir.is_dir()
                    assert (nested_state_dir.stat().st_mode & 0o777) == 0o700
            finally:
                chmod_stub.unlink(missing_ok=True)

            # 5b. Trailing "/." is normalized (so new dirs still get 0700 and symlinks are caught),
            #     parent names ending in a newline are preserved, and nonexistent paths with
            #     interior or trailing ".." are rejected without creating spurious subdirs.
            nl_parent = tmp_path / "r4_nl_parent\n"
            nl_state_dir = nl_parent / "simbox_state"
            env_nl = _controlled_bash_env(bin_dir)
            env_nl["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_nl["SIMBOX_GUEST_STATE_DIR"] = str(nl_state_dir)
            proc_nl = subprocess.run(
                _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                input=f"umask 022\n{script_text}",
                capture_output=True,
                text=True,
                env=env_nl,
                timeout=15,
                check=False,
            )
            assert proc_nl.returncode == 0, proc_nl.stderr
            assert nl_state_dir.is_dir()
            assert (nl_state_dir.stat().st_mode & 0o777) == 0o700

            dot_state_dir = tmp_path / "r4_trailing_dot_0700"
            env_dot = _controlled_bash_env(bin_dir)
            env_dot["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_dot["SIMBOX_GUEST_STATE_DIR"] = f"{dot_state_dir}/./"
            proc_dot = subprocess.run(
                _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                input=f"umask 022\n{script_text}",
                capture_output=True,
                text=True,
                env=env_dot,
                timeout=15,
                check=False,
            )
            assert proc_dot.returncode == 0, proc_dot.stderr
            assert dot_state_dir.is_dir()
            assert (dot_state_dir.stat().st_mode & 0o777) == 0o700

            sym_target = tmp_path / "r4_sym_target"
            sym_target.mkdir()
            sym_state = tmp_path / "r4_sym_state"
            sym_state.symlink_to(sym_target)
            env_sym_dot = _controlled_bash_env(bin_dir)
            env_sym_dot["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_sym_dot["SIMBOX_GUEST_STATE_DIR"] = f"{sym_state}/."
            proc_sym_dot = subprocess.run(
                _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_sym_dot,
                timeout=15,
                check=False,
            )
            assert proc_sym_dot.returncode == 0, proc_sym_dot.stderr
            assert "is a symlink or non-directory" in proc_sym_dot.stdout

            for bad_dotdot_root, suffix in (
                (tmp_path / "r4_absent_dotdot", "sub/.."),
                (tmp_path / "r4_interior_dotdot", "state/../state"),
            ):
                env_dotdot = _controlled_bash_env(bin_dir)
                env_dotdot["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
                env_dotdot["SIMBOX_GUEST_STATE_DIR"] = f"{bad_dotdot_root}/{suffix}"
                proc_dotdot = subprocess.run(
                    _bash_compat32_argv("-s", "--", "--restore-ui", "--no-sim-tune"),
                    input=script_text,
                    capture_output=True,
                    text=True,
                    env=env_dotdot,
                    timeout=15,
                    check=False,
                )
                assert proc_dotdot.returncode == 0, proc_dotdot.stderr
                assert "refusing to create" in proc_dotdot.stdout
                assert not bad_dotdot_root.exists()

            # 6. Auto simulator discovery skips watchOS-only booted devices, while explicit
            #    --sim-udid still targets the requested UDID.
            watch_udid = "11111111-2222-3333-4444-555555555555"
            xcrun_log = tmp_path / "r4_xcrun.log"
            (bin_dir / "xcrun").write_text(
                "#!/bin/sh\n"
                f'echo "xcrun $*" >> {shlex.quote(str(xcrun_log))}\n'
                'if [ "$1" = "simctl" ] && [ "$2" = "list" ]; then\n'
                '  echo "== Devices =="\n'
                '  echo "-- watchOS 26.5 --"\n'
                f'  echo "    Apple Watch Ultra ({watch_udid}) (Booted)"\n'
                "fi\n",
                encoding="utf-8",
            )
            (bin_dir / "xcrun").chmod(0o755)
            env_watch = _controlled_bash_env(bin_dir)
            env_watch["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "missing_etc_ssh")
            env_watch["SIMBOX_GUEST_STATE_DIR"] = str(tmp_path / "r4_watch_state")
            proc_watch_auto = subprocess.run(
                _bash_compat32_argv("-s", "--"),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_watch,
                timeout=15,
                check=False,
            )
            assert proc_watch_auto.returncode == 0, proc_watch_auto.stderr
            assert "sim:daemons (no booted iOS Simulator" in proc_watch_auto.stdout
            assert watch_udid not in xcrun_log.read_text(encoding="utf-8")

            xcrun_log.unlink()
            proc_watch_explicit = subprocess.run(
                _bash_compat32_argv("-s", "--", "--sim-udid", watch_udid),
                input=script_text,
                capture_output=True,
                text=True,
                env=env_watch,
                timeout=15,
                check=False,
            )
            assert proc_watch_explicit.returncode == 0, proc_watch_explicit.stderr
            assert f"xcrun simctl spawn {watch_udid} launchctl disable" in xcrun_log.read_text(
                encoding="utf-8"
            )

    def test_bash_compat32_argv_omits_flag_on_stock_bash32(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # _bash_supports_compat32 must isolate from host BASH_ENV and return False on Bash 3.2.
        leaked_marker = tmp_path / "bash_env_leaked"
        poison_env_script = tmp_path / "poison_bash_env.sh"
        poison_env_script.write_text(
            f"echo leaked > {shlex.quote(str(leaked_marker))}\nexit 1\n",
            encoding="utf-8",
        )
        monkeypatch.setenv("BASH_ENV", str(poison_env_script))

        real_bash_wrapper = tmp_path / "real_bash_wrapper.sh"
        real_bash_wrapper.write_text(
            f'#!/bin/sh\nexec {shlex.quote(_bash_executable())} "$@"\n',
            encoding="utf-8",
        )
        real_bash_wrapper.chmod(0o755)
        fake_bash32 = tmp_path / "fake_bash32.sh"
        fake_bash32.write_text(
            '#!/bin/sh\nif [ "$1" = "-O" ] && [ "$2" = "compat32" ]; then exit 2; fi\nexit 0\n',
            encoding="utf-8",
        )
        fake_bash32.chmod(0o755)

        try:
            assert _bash_supports_compat32(str(real_bash_wrapper)) == _bash_supports_compat32(
                _bash_executable()
            )
            assert not leaked_marker.exists()
            assert _bash_supports_compat32(str(fake_bash32)) is False
        finally:
            _bash_supports_compat32.cache_clear()

        import _iphone_helpers

        monkeypatch.setattr(_iphone_helpers, "_bash_executable", lambda: "/bin/bash")
        monkeypatch.setattr(_iphone_helpers, "_bash_supports_compat32", lambda _exe: False)
        assert _bash_compat32_argv("-s", "--", "--restore-ui") == [
            "/bin/bash",
            "-s",
            "--",
            "--restore-ui",
        ]

        monkeypatch.setattr(_iphone_helpers, "_bash_supports_compat32", lambda _exe: True)
        assert _bash_compat32_argv("-s", "--", "--restore-ui") == [
            "/bin/bash",
            "-O",
            "compat32",
            "-s",
            "--",
            "--restore-ui",
        ]
