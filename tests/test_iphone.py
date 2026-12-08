from __future__ import annotations

import importlib.resources
import json
import logging
import os
import shlex
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from simbox.errors import IphoneBridgeError, SshError
from simbox.iphone import (
    _ENV_PROBE_CMD,
    GuestSshClient,
    IphoneBridge,
    SshConfig,
    _validate_app_bundle_tree,
    parse_guest_environment,
    parse_simctl_devices,
    render_ssh_config_entry,
    validate_bundle_id,
    validate_open_url,
    validate_udid,
)

SAMPLE_UDID = "12345678-1234-1234-1234-1234567890AB"
SAMPLE_UDID_2 = "ABCDEFAB-1234-5678-90AB-CDEFABCDEF12"


def _bash_executable() -> str:
    return shutil.which("bash") or "/bin/bash"


def _controlled_bash_env(bin_dir: Path | None = None) -> dict[str, str]:
    path_entries = [str(bin_dir)] if bin_dir is not None else []
    path_entries.extend(["/usr/bin", "/bin"])
    env = {
        "PATH": ":".join(path_entries),
        "LC_ALL": "C",
    }
    if "HOME" in os.environ:
        env["HOME"] = os.environ["HOME"]
    return env


def _write_python3_wrapper(bin_dir: Path) -> None:
    wrapper = bin_dir / "python3"
    wrapper.write_text(
        f'#!/bin/sh\nexec {shlex.quote(sys.executable)} "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o755)


def _completed(
    stdout: str = "", stderr: str = "", returncode: int = 0
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=["ssh"], returncode=returncode, stdout=stdout, stderr=stderr
    )


class TestSshConfigAndArgvSafety:
    def test_build_ssh_and_scp_argv_including_identities_only_and_devnull_config(
        self, tmp_path: Path
    ) -> None:
        key = tmp_path / "id_ed25519"
        kh = tmp_path / "known_hosts"
        cfg = SshConfig(
            host="127.0.0.1",
            port=2222,
            user="simbox",
            identity_file=key,
            known_hosts_file=kh,
            connect_timeout=15,
        )
        client = GuestSshClient(cfg)

        ssh_argv = client.build_ssh_argv("uname -a")
        assert ssh_argv == [
            "ssh",
            "-F",
            "/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=15",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            f'UserKnownHostsFile="{kh}"',
            "-o",
            "LogLevel=ERROR",
            "-o",
            "IdentitiesOnly=yes",
            "-i",
            str(key),
            "-p",
            "2222",
            "--",
            "simbox@127.0.0.1",
            "uname -a",
        ]

        local_app = tmp_path / "Demo.app"
        local_app.mkdir()
        scp_up = client.build_scp_to_guest_argv(local_app, "/tmp/demo", recursive=True)
        assert scp_up[0] == "scp"
        assert "-F" in scp_up and "/dev/null" in scp_up
        assert "IdentitiesOnly=yes" in scp_up
        assert "-P" in scp_up and "2222" in scp_up
        assert "-r" in scp_up
        sep = scp_up.index("--")
        assert scp_up[sep + 1 :] == [str(local_app.resolve()), "simbox@127.0.0.1:/tmp/demo"]

        scp_down = client.build_scp_from_guest_argv("/tmp/shot.png", tmp_path / "out.png")
        sep_down = scp_down.index("--")
        assert scp_down[sep_down + 1 :] == [
            "simbox@127.0.0.1:/tmp/shot.png",
            str((tmp_path / "out.png").resolve()),
        ]

    def test_ipv6_hosts_are_bracketed_in_scp_argv(self, tmp_path: Path) -> None:
        cfg = SshConfig(host="::1", port=2222, user="simbox", known_hosts_file=tmp_path / "kh")
        client = GuestSshClient(cfg)
        local_file = tmp_path / "a.txt"
        local_file.write_text("hi", encoding="utf-8")

        ssh_argv = client.build_ssh_argv("true")
        assert ssh_argv[-2] == "simbox@::1"

        up = client.build_scp_to_guest_argv(local_file, "/tmp/a.txt")
        assert up[-1] == "simbox@[::1]:/tmp/a.txt"

        down = client.build_scp_from_guest_argv("/tmp/a.txt", tmp_path / "out.txt")
        assert down[-2] == "simbox@[::1]:/tmp/a.txt"

    @pytest.mark.parametrize(
        "bad_host",
        ["-oProxyCommand=id", "--evil", "127.0.0.1 -p 22", "user@host", "host/path", ""],
    )
    def test_rejects_option_injection_in_host(self, bad_host: str) -> None:
        with pytest.raises(SshError, match="Invalid SSH host"):
            SshConfig(host=bad_host)

    @pytest.mark.parametrize(
        "bad_user",
        ["-oProxyCommand=id", "Admin", "bad user", "user;id", "", "0digit"],
    )
    def test_rejects_invalid_user(self, bad_user: str) -> None:
        with pytest.raises(SshError, match="Invalid SSH username"):
            SshConfig(user=bad_user)

    @pytest.mark.parametrize("bad_port", [0, -1, 65536, True])
    def test_rejects_invalid_port(self, bad_port: int) -> None:
        with pytest.raises(SshError, match="SSH port"):
            SshConfig(port=bad_port)

    def test_rejects_unsafe_remote_local_and_ssh_config_paths(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        with pytest.raises(SshError, match="Invalid identity_file"):
            SshConfig(identity_file=Path("-oProxyCommand=id"))
        with pytest.raises(SshError, match="Invalid identity_file"):
            SshConfig(identity_file=Path('/tmp/bad"key'))
        with pytest.raises(SshError, match="Invalid known_hosts_file"):
            SshConfig(known_hosts_file=Path("/tmp/%h/known_hosts"))
        with pytest.raises(SshError, match="Invalid known_hosts_file"):
            SshConfig(known_hosts_file=Path("/tmp/${HOME}/known_hosts"))
        with pytest.raises(SshError, match="Invalid identity_file"):
            SshConfig(identity_file=Path("/tmp/${USER}_key"))

        # Validation must run AFTER expanduser() too (including default SIMBOX_HOME/known_hosts!).
        monkeypatch.setenv("HOME", "/tmp/evil\nProxyCommand id")
        with pytest.raises(SshError, match="Invalid identity_file"):
            SshConfig(identity_file=Path("~/.ssh/id_ed25519"))

        monkeypatch.setenv("HOME", "/tmp/${HOME}/dir")
        with pytest.raises(SshError, match="Invalid identity_file"):
            SshConfig(identity_file=Path("~/.ssh/id_ed25519"))

        monkeypatch.setenv("SIMBOX_HOME", '/tmp/bad"simbox')
        client_bad_default = GuestSshClient(SshConfig())
        with pytest.raises(SshError, match="Invalid known_hosts_file"):
            _ = client_bad_default.known_hosts_path
        with pytest.raises(SshError, match="Invalid known_hosts_file"):
            render_ssh_config_entry("ios27", SshConfig())

        monkeypatch.delenv("SIMBOX_HOME", raising=False)
        monkeypatch.setenv("HOME", str(tmp_path))

        client = GuestSshClient(SshConfig(known_hosts_file=tmp_path / "kh"))
        with pytest.raises(SshError, match="Invalid remote path"):
            client.build_scp_from_guest_argv("/tmp/a;rm -rf /", tmp_path / "out.png")
        with pytest.raises(SshError, match="Invalid remote path"):
            client.build_scp_from_guest_argv("-evil", tmp_path / "out.png")
        # NUL validated BEFORE Path.resolve() (must raise SshError, not raw ValueError).
        with pytest.raises(SshError, match="Invalid local path"):
            client.build_scp_to_guest_argv(Path("/tmp/bad\x00file"), "/tmp/ok")
        with pytest.raises(SshError, match="Invalid local path"):
            client.build_scp_from_guest_argv("/tmp/ok", Path("/tmp/bad\x00file"))

    def test_spaces_apostrophes_and_backslashes_in_ssh_paths_are_quoted_cleanly(
        self, tmp_path: Path
    ) -> None:
        special = tmp_path / "O'Brien dir"
        special.mkdir()
        kh = special / "known hosts"
        key = special / "my's key"
        cfg = SshConfig(identity_file=key, known_hosts_file=kh)
        client = GuestSshClient(cfg)

        ssh_argv = client.build_ssh_argv("true")
        assert f'UserKnownHostsFile="{kh}"' in ssh_argv
        # Direct -i argv value remains unquoted as a separate argv token.
        i_idx = ssh_argv.index("-i")
        assert ssh_argv[i_idx + 1] == str(key)

        stanza = render_ssh_config_entry("ios27", cfg)
        assert f'    UserKnownHostsFile "{kh}"' in stanza
        assert f'    IdentityFile "{key}"' in stanza
        assert "    IdentitiesOnly yes" in stanza

        # Backslashes are escaped inside double quotes for SSH config serialization.
        bs_kh = Path(r"/tmp/a\b/known_hosts")
        bs_cfg = SshConfig(known_hosts_file=bs_kh)
        bs_stanza = render_ssh_config_entry("ios27", bs_cfg)
        assert r'    UserKnownHostsFile "/tmp/a\\b/known_hosts"' in bs_stanza

    def test_known_hosts_mkdir_oserror_raises_path_specific_ssh_error(self, tmp_path: Path) -> None:
        blocker = tmp_path / "not_a_dir"
        blocker.write_text("file", encoding="utf-8")
        bad_kh = blocker / "sub" / "known_hosts"
        client = GuestSshClient(SshConfig(known_hosts_file=bad_kh))

        with pytest.raises(
            SshError, match=f"Failed to create known_hosts directory .*{blocker.name}"
        ):
            client.run("true")

        with pytest.raises(
            SshError, match=f"Failed to create known_hosts directory .*{blocker.name}"
        ):
            client.wait_ready(timeout_seconds=1.0, poll_interval=0.0)

    def test_wait_ready_retries_times_out_and_respects_subsecond_budget(
        self, tmp_path: Path
    ) -> None:
        client = GuestSshClient(SshConfig(known_hosts_file=tmp_path / "kh", connect_timeout=10))
        attempts = {"n": 0}

        def flaky_run(_cmd: str, *, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
            attempts["n"] += 1
            if attempts["n"] < 3:
                raise SshError("connection refused")
            return _completed()

        with patch.object(client, "run", side_effect=flaky_run):
            assert client.wait_ready(timeout_seconds=5.0, poll_interval=0.0) is True
        assert attempts["n"] == 3

        seen_timeouts: list[float] = []

        def record_timeout(_cmd: str, *, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
            seen_timeouts.append(timeout)
            raise SshError("down")

        with patch.object(client, "run", side_effect=record_timeout):
            assert client.wait_ready(timeout_seconds=0.08, poll_interval=0.01) is False
        assert seen_timeouts
        assert all(0.0 < t <= 0.08 for t in seen_timeouts)


class TestParsersAndValidators:
    def test_env_probe_cmd_uses_no_tmp_files(self) -> None:
        assert "/tmp/" not in _ENV_PROBE_CMD

    def test_parse_simctl_devices(self) -> None:
        sample = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                        {
                            "udid": SAMPLE_UDID,
                            "name": "simbox-iphone",
                            "state": "Booted",
                            "isAvailable": True,
                        },
                        {
                            "udid": SAMPLE_UDID_2,
                            "name": "iPhone 17 Pro",
                            "state": "Shutdown",
                            "isAvailable": False,
                        },
                    ]
                }
            }
        )
        devices = parse_simctl_devices(sample)
        assert len(devices) == 2
        assert devices[0].udid == SAMPLE_UDID
        assert devices[0].state == "Booted"
        assert devices[0].is_available is True
        assert devices[1].is_available is False

        with pytest.raises(IphoneBridgeError, match="Malformed JSON"):
            parse_simctl_devices("{not-json")
        with pytest.raises(IphoneBridgeError, match="missing 'devices'"):
            parse_simctl_devices("{}")

    def test_parse_guest_environment_probe_and_json(self) -> None:
        probe_out = (
            "MACOS_VERSION=27.2.1\n"
            "MACOS_BUILD=26B131\n"
            "ARCH=arm64\n"
            "XCODE_VERSION=Xcode 18.0\n"
            "SIMCTL_AVAILABLE=1\n"
            "RUNTIMES_JSON_BEGIN\n"
            '{"runtimes": [{"name": "iOS 27.2", "isAvailable": true}]}\n'
            "RUNTIMES_JSON_END\n"
        )
        env = parse_guest_environment(probe_out)
        assert env.macos_version == "27.2.1"
        assert env.macos_build == "26B131"
        assert env.arch == "arm64"
        assert env.xcode_version == "Xcode 18.0"
        assert env.simctl_available is True
        assert env.runtimes == ["iOS 27.2"]

        env_json = parse_guest_environment(json.dumps(env.to_dict()))
        assert env_json == env

        # Malformed non-list 'runtimes' payloads must not crash with TypeError.
        for bad_json in ('{"runtimes": null}', '{"runtimes": 123}', '{"runtimes": "iOS"}'):
            bad_probe = (
                "MACOS_VERSION=27.2.1\n"
                "ARCH=arm64\n"
                "SIMCTL_AVAILABLE=1\n"
                "RUNTIMES_JSON_BEGIN\n"
                f"{bad_json}\n"
                "RUNTIMES_JSON_END\n"
            )
            parsed_bad = parse_guest_environment(bad_probe)
            assert parsed_bad.simctl_available is True
            assert parsed_bad.runtimes == []

    def test_udid_bundle_id_and_url_validators(self) -> None:
        assert validate_udid("booted") == "booted"
        assert validate_udid(SAMPLE_UDID) == SAMPLE_UDID
        with pytest.raises(IphoneBridgeError):
            validate_udid("not-a-uuid; id")

        assert validate_bundle_id("com.x10xcapital.app") == "com.x10xcapital.app"
        with pytest.raises(IphoneBridgeError):
            validate_bundle_id("-bad.bundle")
        with pytest.raises(IphoneBridgeError):
            validate_bundle_id("com.app;rm -rf /")

        assert validate_open_url("https://x10xcapital.com/app") == "https://x10xcapital.com/app"
        assert validate_open_url("exp://127.0.0.1:8081") == "exp://127.0.0.1:8081"
        assert validate_open_url("x10x://portfolio/holdings") == "x10x://portfolio/holdings"
        with pytest.raises(IphoneBridgeError):
            validate_open_url("javascript:alert(1)")
        with pytest.raises(IphoneBridgeError):
            validate_open_url("https://example.com/a b")


class TestIphoneBridge:
    def _make_bridge(self) -> tuple[IphoneBridge, MagicMock]:
        ssh = MagicMock(spec=GuestSshClient)
        return IphoneBridge(ssh), ssh

    def test_boot_by_name_and_launch_and_open_url(self) -> None:
        bridge, ssh = self._make_bridge()
        devices_json = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                        {
                            "udid": SAMPLE_UDID,
                            "name": "simbox-iphone",
                            "state": "Shutdown",
                            "isAvailable": True,
                        }
                    ]
                }
            }
        )
        ssh.run.side_effect = [
            _completed(devices_json),
            _completed(""),
            _completed("com.x10x.app: 4242\n"),
            _completed(""),
            _completed(""),
        ]

        assert "Booted" in bridge.boot("simbox-iphone")
        assert bridge.launch_app(SAMPLE_UDID, "com.x10x.app", args=("--env", "staging")) == (
            "com.x10x.app: 4242"
        )
        bridge.open_url("booted", "exp://127.0.0.1:8081")
        bridge.shutdown("booted")

        cmds = [call.args[0] for call in ssh.run.call_args_list]
        assert cmds[1] == f"xcrun simctl boot {SAMPLE_UDID}"
        assert cmds[2] == f"xcrun simctl launch {SAMPLE_UDID} com.x10x.app --env staging"
        assert cmds[3] == "xcrun simctl openurl booted exp://127.0.0.1:8081"
        assert cmds[4] == "xcrun simctl shutdown booted"

    def test_install_app_rejects_ipa_and_nul_and_uploads_validated_tar_preserving_symlinks(
        self, tmp_path: Path
    ) -> None:
        bridge, ssh = self._make_bridge()

        # NUL rejected BEFORE resolve() (must raise IphoneBridgeError, not ValueError).
        with pytest.raises(IphoneBridgeError, match="Invalid app bundle path"):
            bridge.install_app(SAMPLE_UDID, Path("/tmp/bad\x00.app"))

        # .ipa explicitly rejected with helpful message (direct or via .app symlink).
        ipa_file = tmp_path / "MyApp.ipa"
        ipa_file.write_bytes(b"PK\x03\x04")
        with pytest.raises(IphoneBridgeError, match=r"simulator-built \.app bundle directory"):
            bridge.install_app(SAMPLE_UDID, ipa_file)

        ipa_symlink = tmp_path / "Tricky.app"
        ipa_symlink.symlink_to(ipa_file)
        with pytest.raises(IphoneBridgeError, match=r"simulator-built \.app bundle directory"):
            bridge.install_app(SAMPLE_UDID, ipa_symlink)

        # Non-directory target behind .app symlink is rejected.
        plain_file = tmp_path / "not_a_dir"
        plain_file.write_text("hi", encoding="utf-8")
        file_link = tmp_path / "FileTarget.app"
        file_link.symlink_to(plain_file)
        with pytest.raises(IphoneBridgeError, match=r"expected a simulator-built"):
            bridge.install_app(SAMPLE_UDID, file_link)

        # Symlink Latest.app -> build/output_dir (without .app on target) is accepted,
        # and internal framework symlinks are preserved in the uploaded tar archive.
        output_dir = tmp_path / "build" / "output_dir"
        fw_ver_a = output_dir / "Frameworks" / "Core.framework" / "Versions" / "A"
        fw_ver_a.mkdir(parents=True)
        (fw_ver_a / "Core").write_bytes(b"\xcf\xfa\xed\xfe")
        (fw_ver_a / "Core").chmod(0o755)
        (output_dir / "Frameworks" / "Core.framework" / "Versions" / "Current").symlink_to("A")
        (output_dir / "Frameworks" / "Core.framework" / "Core").symlink_to("Versions/Current/Core")
        (output_dir / "Info.plist").write_text("<plist/>", encoding="utf-8")

        link_app = tmp_path / "Latest.app"
        link_app.symlink_to(output_dir)

        captured_members: dict[str, tarfile.TarInfo] = {}

        def inspect_tar_upload(
            local_tar: Path, remote_tar: str, **_kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            assert remote_tar.endswith("/app.tar")
            with tarfile.open(local_tar, mode="r") as tf:
                for member in tf.getmembers():
                    captured_members[member.name] = member
            return _completed()

        ssh.run.return_value = _completed()
        ssh.copy_to_guest.side_effect = inspect_tar_upload

        result = bridge.install_app(SAMPLE_UDID, link_app)
        assert "Latest.app" in result

        upload_dst = ssh.copy_to_guest.call_args.args[1]
        assert upload_dst.endswith("/app.tar")
        assert ssh.copy_to_guest.call_args.kwargs.get("recursive", False) is False

        # Verify tar contents preserve relative internal symlinks strictly under app.app/.
        assert "app.app" in captured_members
        assert "app.app/Info.plist" in captured_members
        assert captured_members["app.app/Info.plist"].isreg()
        cur_link = captured_members["app.app/Frameworks/Core.framework/Versions/Current"]
        assert cur_link.issym()
        assert cur_link.linkname == "A"
        bin_link = captured_members["app.app/Frameworks/Core.framework/Core"]
        assert bin_link.issym()
        assert bin_link.linkname == "Versions/Current/Core"

        remote_tmp = upload_dst.rsplit("/", 1)[0]
        cmds = [call.args[0] for call in ssh.run.call_args_list]
        assert cmds[0] == f"mkdir -p -- {remote_tmp} && chmod -- 700 {remote_tmp}"
        assert cmds[1] == f"tar -xf {upload_dst} -C {remote_tmp}"
        assert cmds[2] == f"xcrun simctl install {SAMPLE_UDID} {remote_tmp}/app.app"
        assert (
            cmds[3] == f"chmod -R -- u+w {remote_tmp} 2>/dev/null || true; rm -rf -- {remote_tmp}"
        )

    def test_validate_app_bundle_tree_rejects_escaping_symlinks_and_special_files(
        self, tmp_path: Path
    ) -> None:
        bridge, ssh = self._make_bridge()
        outside_file = tmp_path / "secret.txt"
        outside_file.write_text("top-secret", encoding="utf-8")
        outside_dir = tmp_path / "outside_dir"
        outside_dir.mkdir()

        # 1. Absolute symlink rejected.
        app_abs = tmp_path / "Abs.app"
        app_abs.mkdir()
        (app_abs / "leak").symlink_to(outside_file)
        with pytest.raises(IphoneBridgeError, match="absolute target"):
            _validate_app_bundle_tree(app_abs)
        with pytest.raises(IphoneBridgeError, match="absolute target"):
            bridge.install_app(SAMPLE_UDID, app_abs)
        ssh.run.assert_not_called()

        # 2. Relative file symlink escaping bundle root rejected.
        app_rel_file = tmp_path / "RelFile.app"
        (app_rel_file / "Sub").mkdir(parents=True)
        (app_rel_file / "Sub" / "leak").symlink_to("../../secret.txt")
        with pytest.raises(IphoneBridgeError, match="escapes bundle root"):
            _validate_app_bundle_tree(app_rel_file)

        # 3. Relative directory symlink escaping bundle root rejected.
        app_rel_dir = tmp_path / "RelDir.app"
        (app_rel_dir / "Frameworks").mkdir(parents=True)
        (app_rel_dir / "Frameworks" / "Escape").symlink_to("../../outside_dir")
        with pytest.raises(IphoneBridgeError, match="escapes bundle root"):
            _validate_app_bundle_tree(app_rel_dir)

        # 4. Symlink escaping and re-entering via host bundle name rejected.
        app_reenter = tmp_path / "Reenter.app"
        (app_reenter / "Sub").mkdir(parents=True)
        (app_reenter / "Info.plist").write_text("<plist/>", encoding="utf-8")
        (app_reenter / "Sub" / "sneaky").symlink_to("../../Reenter.app/Info.plist")
        with pytest.raises(IphoneBridgeError, match="escapes bundle root"):
            _validate_app_bundle_tree(app_reenter)

        # 5. FIFO special node inside bundle rejected.
        app_fifo = tmp_path / "Fifo.app"
        app_fifo.mkdir()
        os.mkfifo(app_fifo / "pipe")
        with pytest.raises(IphoneBridgeError, match="Unsupported special file"):
            _validate_app_bundle_tree(app_fifo)

    def test_install_app_cleans_up_remote_temp_on_failure_and_logs_cleanup_warning(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        bridge, ssh = self._make_bridge()
        app_dir = tmp_path / "MyApp.app"
        app_dir.mkdir()

        def fake_run(cmd: str, **_kwargs: object) -> subprocess.CompletedProcess[str]:
            if cmd.startswith("xcrun simctl install"):
                raise SshError("install failed")
            if "rm -rf -- /tmp/simbox-app-" in cmd:
                raise SshError("cleanup denied")
            return _completed()

        ssh.run.side_effect = fake_run

        with (
            caplog.at_level(logging.WARNING, logger="simbox.iphone"),
            pytest.raises(SshError, match="install failed"),
        ):
            bridge.install_app(SAMPLE_UDID, app_dir)

        ssh.copy_to_guest.assert_called_once()
        assert ssh.copy_to_guest.call_args.kwargs.get("recursive", False) is False
        last_cmd = ssh.run.call_args_list[-1].args[0]
        assert "chmod -R -- u+w /tmp/simbox-app-" in last_cmd
        assert "rm -rf -- /tmp/simbox-app-" in last_cmd
        assert any(
            "Failed to remove temporary guest path /tmp/simbox-app-" in rec.message
            for rec in caplog.records
        )

    def test_screenshot_atomic_save_short_staging_name_and_isolated_cleanup(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        bridge, ssh = self._make_bridge()
        with pytest.raises(IphoneBridgeError, match="Invalid screenshot output path"):
            bridge.screenshot("booted", Path("/tmp/bad\x00.png"))

        # Long filename (>240 bytes) must still succeed using a short independent staging name.
        long_name = f"{'s' * 240}.png"
        out_png = tmp_path / "screens" / long_name
        seen_local_tmp: list[Path] = []

        def fake_copy_from(
            _remote: str, local_tmp: Path, **_kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            seen_local_tmp.append(local_tmp)
            local_tmp.write_bytes(b"\x89PNG\r\n\x1a\nfake")
            return _completed()

        ssh.run.return_value = _completed()
        ssh.copy_from_guest.side_effect = fake_copy_from

        saved = bridge.screenshot("booted", out_png)
        assert saved == out_png.resolve()
        assert out_png.read_bytes().startswith(b"\x89PNG")
        assert len(seen_local_tmp[0].name) < 64
        assert seen_local_tmp[0].name.startswith(".simbox-shot-")
        assert ssh.run.call_args_list[-1].args[0].startswith("rm -f -- /tmp/simbox-shot-")

        # Local unlink OSError must NOT mask the original SCP error or skip remote cleanup,
        # and remote cleanup SshError must log a warning without masking the original error.
        ssh.reset_mock()

        def failing_remote_cleanup(cmd: str, **_kwargs: object) -> subprocess.CompletedProcess[str]:
            if cmd.startswith("rm -f -- /tmp/simbox-shot-"):
                raise SshError("remote rm failed")
            return _completed()

        ssh.run.side_effect = failing_remote_cleanup
        ssh.copy_from_guest.side_effect = SshError("scp failed")
        bad_out = tmp_path / "screens" / "failed.png"
        with (
            caplog.at_level(logging.WARNING, logger="simbox.iphone"),
            patch.object(Path, "unlink", side_effect=OSError("unlink EPERM")),
            pytest.raises(SshError, match="scp failed"),
        ):
            bridge.screenshot("booted", bad_out)
        assert not bad_out.exists()
        assert ssh.run.call_args_list[-1].args[0].startswith("rm -f -- /tmp/simbox-shot-")
        assert any(
            "Failed to remove temporary guest path /tmp/simbox-shot-" in rec.message
            for rec in caplog.records
        )

    def test_run_guest_script_uses_private_dir_and_cleans_up_on_upload_and_exec_error(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        bridge, ssh = self._make_bridge()
        with pytest.raises(IphoneBridgeError, match="Invalid guest script path"):
            bridge.run_guest_script(Path("/tmp/bad\x00.sh"))

        script = tmp_path / "hello.sh"
        script.write_text("#!/usr/bin/env bash\necho ok\n", encoding="utf-8")

        # 1. Failure during upload MUST still remove the created private remote temp dir.
        ssh.run.return_value = _completed()
        ssh.copy_to_guest.side_effect = SshError("scp upload boom")
        with pytest.raises(SshError, match="scp upload boom"):
            bridge.run_guest_script(script)
        assert "chmod -- 700 /tmp/simbox-script-" in ssh.run.call_args_list[0].args[0]
        assert ssh.run.call_args_list[-1].args[0].startswith("rm -rf -- /tmp/simbox-script-")

        # 2. Failure during execution cleans up the private remote temp dir and logs on rm error.
        ssh.reset_mock()
        ssh.copy_to_guest.side_effect = None

        def fake_run(cmd: str, **_kwargs: object) -> subprocess.CompletedProcess[str]:
            if cmd.startswith("bash "):
                raise SshError("script boom")
            if cmd.startswith("rm -rf -- /tmp/simbox-script-"):
                raise SshError("rm boom")
            return _completed()

        ssh.run.side_effect = fake_run
        with (
            caplog.at_level(logging.WARNING, logger="simbox.iphone"),
            pytest.raises(SshError, match="script boom"),
        ):
            bridge.run_guest_script(script, args=("--boot",))

        assert "chmod -- 700 /tmp/simbox-script-" in ssh.run.call_args_list[0].args[0]
        assert ssh.run.call_args_list[1].args[0].startswith("bash /tmp/simbox-script-")
        assert "--boot" in ssh.run.call_args_list[1].args[0]
        assert ssh.run.call_args_list[-1].args[0].startswith("rm -rf -- /tmp/simbox-script-")
        assert any(
            "Failed to remove temporary guest path /tmp/simbox-script-" in rec.message
            for rec in caplog.records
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
        assert "RemoteForward 8081" in stanza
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
                [
                    _bash_executable(),
                    "-c",
                    'script="$1" && shift && shopt -s compat32 && source "$script"',
                    "_",
                    str(script_path),
                ],
                capture_output=True,
                text=True,
                env=env,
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

    def test_bootstrap_script_python_path_uses_supported_device_types_and_single_runtime_call(
        self, tmp_path: Path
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
            "exit 1\n",
            encoding="utf-8",
        )
        xcrun_stub.chmod(0o755)

        env = _controlled_bash_env(bin_dir)
        with importlib.resources.as_file(resource) as script_path:
            proc = subprocess.run(
                [_bash_executable(), str(script_path), "--boot"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
        assert proc.returncode == 0, proc.stderr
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

    def test_app_bundle_rejects_escape_and_reenter_and_symlink_loop_and_normalizes_0555(
        self, tmp_path: Path
    ) -> None:
        import tarfile as _tarfile

        from simbox.iphone import _pack_app_bundle_tar, _validate_app_bundle_tree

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
            _pack_app_bundle_tar(ro_app, tar_out)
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
                check=False,
            )
        assert proc.returncode == 0, proc.stderr
        parsed = json.loads(proc.stdout)
        assert parsed["simulator"]["udid"] is None
        assert parsed["simulator"]["boot_status"] == "no_supported_iphone_devicetype"
        calls = call_log.read_text(encoding="utf-8").splitlines()
        assert not any("devicetypes" in c for c in calls)
