from __future__ import annotations

import base64
import contextlib
import errno
import importlib.resources
import io
import json
import logging
import os
import shlex
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import threading
import time
import zlib
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from _iphone_helpers import (
    SAMPLE_UDID,
    SAMPLE_UDID_2,
    _bash_compat32_argv,
    _bash_executable,
    _bash_supports_compat32,
    _completed,
    _completed_bytes,
    _controlled_bash_env,
    _minimal_valid_png,
    _resolve_system_tool,
    _write_python3_wrapper,
)

from simbox.errors import IphoneBridgeError, SshError
from simbox.iphone import (
    _ENV_PROBE_CMD,
    GuestSshClient,
    IphoneBridge,
    SshConfig,
    _extract_runtime_names,
    _validate_app_bundle_tree,
    parse_guest_environment,
    parse_simctl_devices,
    validate_bundle_id,
    validate_open_url,
    validate_udid,
    wrap_guest_timeout,
)


@pytest.fixture
def oversized_json_integer() -> Iterator[str]:
    original = sys.get_int_max_str_digits()
    limit = sys.int_info.str_digits_check_threshold
    try:
        sys.set_int_max_str_digits(limit)
        yield "9" * (limit + 1)
    finally:
        sys.set_int_max_str_digits(original)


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

    def test_parse_simctl_devices_ignores_malformed_fields(self) -> None:
        sample = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                        {
                            "udid": None,
                            "name": "iPhone 17",
                            "state": "Shutdown",
                            "isAvailable": True,
                        },
                        {
                            "udid": SAMPLE_UDID,
                            "name": None,
                            "state": "Shutdown",
                            "isAvailable": True,
                        },
                        {
                            "udid": 12345,
                            "name": "iPhone 18",
                            "state": "Shutdown",
                            "isAvailable": True,
                        },
                        {
                            "udid": "   ",
                            "name": "iPhone Blank UDID",
                            "state": "Shutdown",
                            "isAvailable": True,
                        },
                        {
                            "udid": SAMPLE_UDID,
                            "name": "   ",
                            "state": "Shutdown",
                            "isAvailable": True,
                        },
                        {
                            "udid": SAMPLE_UDID_2,
                            "name": "iPhone 19",
                            "state": None,
                            "isAvailable": "false",
                        },
                        {
                            "udid": SAMPLE_UDID,
                            "name": "iPhone Whitespace State",
                            "state": "   ",
                            "isAvailable": True,
                        },
                    ]
                }
            }
        )
        devices = parse_simctl_devices(sample)
        assert len(devices) == 2
        assert devices[0].udid == SAMPLE_UDID_2
        assert devices[0].name == "iPhone 19"
        assert devices[0].state == "Unknown"
        assert devices[0].is_available is False
        assert devices[1].udid == SAMPLE_UDID
        assert devices[1].name == "iPhone Whitespace State"
        assert devices[1].state == "Unknown"
        assert devices[1].is_available is True

    def test_parse_simctl_devices_wraps_json_integer_limit_error(
        self, oversized_json_integer: str
    ) -> None:
        # json.loads raises a plain ValueError (not JSONDecodeError) when an
        # integer literal exceeds the configured conversion limit.
        sample = (
            '{"devices": {"com.apple.CoreSimulator.SimRuntime.iOS-27-2": ['
            + oversized_json_integer
            + "]}}"
        )
        with pytest.raises(IphoneBridgeError, match="Malformed JSON") as caught:
            parse_simctl_devices(sample)
        assert caught.value.hint and "retry" in caught.value.hint

    def test_extract_runtime_names_returns_empty_on_integer_limit_error(
        self, oversized_json_integer: str
    ) -> None:
        runtimes_json = '{"runtimes": [{"name":"iOS 27.2","index":' + oversized_json_integer + "}]}"
        assert _extract_runtime_names(runtimes_json) == []

    @pytest.mark.parametrize(
        ("extra_fields", "expected_available"),
        [
            ({"availability": "(available)"}, True),
            ({"availability": "available"}, True),
            ({"availability": " (Available) "}, True),
            ({"availability": "(unavailable, runtime profile not found)"}, False),
            ({"availability": "   "}, False),
            ({"availability": "false"}, False),
            ({"availability": "(not available)"}, False),
            ({"availability": 123}, False),
            ({"isAvailable": "false", "availability": "(available)"}, False),
            ({"isAvailable": 0, "availability": "(available)"}, False),
            ({"isAvailable": 1, "availability": "(available)"}, False),
            ({"isAvailable": None, "availability": "(available)"}, True),
        ],
    )
    def test_parse_simctl_devices_availability_fail_closed(
        self,
        extra_fields: dict[str, object],
        expected_available: bool,
    ) -> None:
        sample = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                        {
                            "udid": SAMPLE_UDID,
                            "name": "iPhone Test",
                            "state": "Shutdown",
                            **extra_fields,
                        }
                    ]
                }
            }
        )
        devices = parse_simctl_devices(sample)
        assert len(devices) == 1
        assert devices[0].is_available is expected_available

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

    def test_parse_guest_environment_wraps_json_integer_limit_error(
        self, oversized_json_integer: str
    ) -> None:
        with pytest.raises(IphoneBridgeError, match="Malformed guest environment JSON") as caught:
            parse_guest_environment('{"x": ' + oversized_json_integer + "}")
        assert caught.value.hint is not None
        assert "retry" in caught.value.hint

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
        booted_devices_json = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                        {
                            "udid": SAMPLE_UDID,
                            "name": "simbox-iphone",
                            "state": "Booted",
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
            _completed(booted_devices_json),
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
        assert f"xcrun simctl boot {SAMPLE_UDID}" in cmds[1]
        assert "exit 124" in cmds[1]
        assert f"xcrun simctl launch {SAMPLE_UDID} com.x10x.app --env staging" in cmds[2]
        assert "exit 124" in cmds[2]
        assert f"xcrun simctl openurl {SAMPLE_UDID} exp://127.0.0.1:8081" in cmds[4]
        assert "exit 124" in cmds[4]
        assert "xcrun simctl shutdown booted" in cmds[5]
        assert "exit 124" in cmds[5]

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
        captured_cmd: list[str] = []

        def inspect_tar_stream(
            cmd: str, writer: object, **_kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            captured_cmd.append(cmd)
            buf = io.BytesIO()
            assert callable(writer)
            writer(buf)
            buf.seek(0)
            with tarfile.open(fileobj=buf, mode="r|") as tf:
                for member in tf:
                    captured_members[member.name] = member
            return _completed()

        ssh.run_stream_stdin.side_effect = inspect_tar_stream

        result = bridge.install_app(SAMPLE_UDID, link_app)
        assert "Latest.app" in result
        ssh.copy_to_guest.assert_not_called()
        ssh.run.assert_not_called()
        ssh.run_stream_stdin.assert_called_once()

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

        cmd = captured_cmd[0]
        argv = shlex.split(cmd)
        assert argv[:2] == ["bash", "-c"]
        assert len(argv) == 3
        script = argv[2]
        assert "SECONDS=0;" in script
        assert "mkdir -p -- /tmp/simbox-app-" in script
        assert "chmod -- 700 /tmp/simbox-app-" in script
        assert "trap 'chmod -R -- u+w /tmp/simbox-app-" in script
        assert "trap 'exit 129' HUP" in script
        assert "trap 'exit 130' INT" in script
        assert "trap 'exit 143' TERM" in script
        assert "tar -xf - -C /tmp/simbox-app-" in script
        assert f"xcrun simctl install {SAMPLE_UDID} /tmp/simbox-app-" in script
        assert "/app.app" in script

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

        ssh.run_stream_stdin.side_effect = SshError("install failed")
        ssh.run.side_effect = SshError("cleanup denied")

        with (
            caplog.at_level(logging.WARNING, logger="simbox.iphone"),
            pytest.raises(SshError, match="install failed"),
        ):
            bridge.install_app(SAMPLE_UDID, app_dir)

        ssh.run_stream_stdin.assert_called_once()
        last_cmd = ssh.run.call_args_list[-1].args[0]
        assert "chmod -R -- u+w /tmp/simbox-app-" in last_cmd
        assert "rm -rf -- /tmp/simbox-app-" in last_cmd
        assert any(
            "Failed to remove temporary guest path /tmp/simbox-app-" in rec.message
            for rec in caplog.records
        )

    def test_install_app_mid_stream_iphone_bridge_error_cleans_up_remote_temp(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        bridge, ssh = self._make_bridge()
        app_dir = tmp_path / "Flaky.app"
        app_dir.mkdir()
        (app_dir / "Info.plist").write_text("<plist/>", encoding="utf-8")

        ssh.run_stream_stdin.side_effect = IphoneBridgeError("TOCTOU read failure mid-stream")
        ssh.run.return_value = _completed()

        with pytest.raises(IphoneBridgeError, match="TOCTOU read failure mid-stream"):
            bridge.install_app(SAMPLE_UDID, app_dir)

        ssh.run.assert_called_once()
        cleanup_cmd = ssh.run.call_args.args[0]
        assert "chmod -R -- u+w /tmp/simbox-app-" in cleanup_cmd
        assert "rm -rf -- /tmp/simbox-app-" in cleanup_cmd

        # Even if cleanup fails, primary IphoneBridgeError is not masked and warning is logged.
        ssh.reset_mock()
        ssh.run_stream_stdin.side_effect = IphoneBridgeError("bundle vanished")
        ssh.run.side_effect = SshError("cleanup ssh dropped")
        with (
            caplog.at_level(logging.WARNING, logger="simbox.iphone"),
            pytest.raises(IphoneBridgeError, match="bundle vanished"),
        ):
            bridge.install_app(SAMPLE_UDID, app_dir)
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

        def _make_writer(payload: bytes) -> object:
            def _writer(
                _cmd: str, dest_path: Path, *, max_bytes: int, timeout: float = 60.0
            ) -> int:
                assert max_bytes == 100 * 1024 * 1024
                dest_path.write_bytes(payload)
                return len(payload)

            return _writer

        # Long filename (>240 bytes) must still succeed using a short independent staging name
        # in a single bounded streaming SSH call.
        long_name = f"{'s' * 240}.png"
        out_png = tmp_path / "screens" / long_name
        seen_local_tmp: list[Path] = []
        orig_replace = os.replace

        def spy_replace(
            src: os.PathLike[str] | str,
            dst: os.PathLike[str] | str,
            **kwargs: object,
        ) -> None:
            seen_local_tmp.append(Path(src))
            orig_replace(src, dst, **kwargs)  # type: ignore[arg-type]

        valid_png = _minimal_valid_png()
        ssh.run_stdout_to_file.side_effect = _make_writer(valid_png)

        with patch("simbox.iphone.os.replace", side_effect=spy_replace):
            saved = bridge.screenshot("booted", out_png)
        assert saved == out_png.resolve()
        assert out_png.read_bytes() == valid_png
        assert len(seen_local_tmp) == 1
        assert len(seen_local_tmp[0].name) < 64
        assert seen_local_tmp[0].name.startswith(".simbox-shot-")
        ssh.run_stdout_to_file.assert_called_once()
        shot_cmd = ssh.run_stdout_to_file.call_args.args[0]
        assert "trap 'rm -f -- /tmp/simbox-shot-" in shot_cmd
        assert "trap 'exit 129' HUP" in shot_cmd
        assert "trap 'exit 130' INT" in shot_cmd
        assert "trap 'exit 143' TERM" in shot_cmd
        assert "xcrun simctl io booted screenshot /tmp/simbox-shot-" in shot_cmd
        assert ">&2 && cat -- /tmp/simbox-shot-" in shot_cmd
        ssh.run.assert_not_called()
        ssh.run_bytes.assert_not_called()
        ssh.copy_from_guest.assert_not_called()

        # Valid solid-black PNG MUST succeed in IphoneBridge.screenshot() (structural check only).
        def _png_chunk(ctype: bytes, data: bytes) -> bytes:
            crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
            return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

        solid_black_png = (
            b"\x89PNG\r\n\x1a\n"
            + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0))
            + _png_chunk(b"IDAT", zlib.compress((b"\x00" + b"\x00\x00\x00" * 2) * 2))
            + _png_chunk(b"IEND", b"")
        )
        ssh.reset_mock()
        ssh.run_stdout_to_file.side_effect = _make_writer(solid_black_png)
        black_out = tmp_path / "screens" / "solid-black.png"
        assert bridge.screenshot("booted", black_out) == black_out.resolve()
        assert black_out.read_bytes() == solid_black_png

        # Empty or non-PNG output raises IphoneBridgeError without writing destination.
        ssh.reset_mock()
        ssh.run_stdout_to_file.side_effect = _make_writer(b"not a png")
        bad_png = tmp_path / "screens" / "nonpng.png"
        with pytest.raises(IphoneBridgeError, match="empty, non-PNG, or corrupted PNG"):
            bridge.screenshot("booted", bad_png)
        assert not bad_png.exists()

        # Corrupted IDAT CRC (with valid signature + IEND + >= 67 bytes) AND truncated PNGs MUST
        # fail with IphoneBridgeError and preserve any existing destination file.
        bad_crc_idat = bytearray(
            _png_chunk(b"IDAT", zlib.compress((b"\x00" + b"\x11\x22\x33" * 2) * 2))
        )
        bad_crc_idat[-1] ^= 0xFF
        corrupt_crc_png = (
            b"\x89PNG\r\n\x1a\n"
            + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0))
            + bytes(bad_crc_idat)
            + _png_chunk(b"IEND", b"")
        )
        assert len(corrupt_crc_png) >= 67
        existing_dest = tmp_path / "screens" / "existing.png"
        existing_dest.write_bytes(b"original-good-screenshot")
        for bad_payload, expected_reason in (
            (b"\x89PNG\r\n\x1a\nshort", "file_too_small"),
            (valid_png[:-1], "truncated_chunk_header"),
            (b"\x89PNG\r\n\x1a\n" + b"\x00" * 100, "invalid_chunk_crc"),
            (corrupt_crc_png, "invalid_chunk_crc"),
        ):
            ssh.reset_mock()
            ssh.run_stdout_to_file.side_effect = _make_writer(bad_payload)
            with pytest.raises(IphoneBridgeError, match=expected_reason):
                bridge.screenshot("booted", existing_dest)
            assert existing_dest.read_bytes() == b"original-good-screenshot"

        # On run_stdout_to_file SshError, defensive remote cleanup runs and logs warning cleanly.
        ssh.reset_mock()
        ssh.run_stdout_to_file.side_effect = SshError("stream failed")
        ssh.run.side_effect = SshError("remote rm failed")
        bad_out = tmp_path / "screens" / "failed.png"
        with (
            caplog.at_level(logging.WARNING, logger="simbox.iphone"),
            pytest.raises(SshError, match="stream failed"),
        ):
            bridge.screenshot("booted", bad_out)
        assert not bad_out.exists()
        assert ssh.run.call_args_list[-1].args[0].startswith("rm -f -- /tmp/simbox-shot-")
        assert any(
            "Failed to remove temporary guest path /tmp/simbox-shot-" in rec.message
            for rec in caplog.records
        )

    def test_run_stdout_to_file_aborts_on_oversized_stream_and_preserves_existing_dest(
        self, tmp_path: Path
    ) -> None:
        client = GuestSshClient(
            SshConfig(port=2252, known_hosts_file=tmp_path / "kh", multiplex=False)
        )
        out_path = tmp_path / "bounded.bin"
        py_flood = (
            "import sys\n"
            "chunk = b'X' * 65536\n"
            "for _ in range(200):\n"
            "    try:\n"
            "        sys.stdout.buffer.write(chunk)\n"
            "        sys.stdout.buffer.flush()\n"
            "    except BrokenPipeError:\n"
            "        break\n"
        )
        with (
            patch.object(client, "build_ssh_argv", return_value=[sys.executable, "-c", py_flood]),
            pytest.raises(SshError, match="exceeded maximum size of 131072 bytes"),
        ):
            client.run_stdout_to_file("ignored", out_path, max_bytes=131072, timeout=10.0)
        assert not out_path.exists()

        # Verify IphoneBridge.screenshot preserves existing dest and runs remote cleanup on
        # oversized stdout abort.
        existing_dest = tmp_path / "existing-shot.png"
        existing_dest.write_bytes(b"keep-existing-png")
        bridge = IphoneBridge(client)
        with (
            patch("simbox.iphone.MAX_PNG_FILE_BYTES", 131072),
            patch.object(client, "build_ssh_argv", return_value=[sys.executable, "-c", py_flood]),
            patch.object(client, "run", return_value=_completed()) as mock_cleanup,
            pytest.raises(SshError, match="exceeded maximum size of 131072 bytes"),
        ):
            bridge.screenshot("booted", existing_dest)
        assert existing_dest.read_bytes() == b"keep-existing-png"
        assert mock_cleanup.call_count == 1
        assert mock_cleanup.call_args.args[0].startswith("rm -f -- /tmp/simbox-shot-")
        # No leftover .simbox-shot-*.tmp files in tmp_path.
        assert list(tmp_path.glob(".simbox-shot-*.tmp")) == []

    def test_run_guest_script_streams_over_stdin_and_validates_local_file(
        self, tmp_path: Path
    ) -> None:
        bridge, ssh = self._make_bridge()
        with pytest.raises(IphoneBridgeError, match="Invalid guest script path"):
            bridge.run_guest_script(Path("/tmp/bad\x00.sh"))
        with pytest.raises(IphoneBridgeError, match="Guest script not found"):
            bridge.run_guest_script(tmp_path / "missing.sh")

        script = tmp_path / "hello.sh"
        script_body = "#!/usr/bin/env bash\necho ok\n"
        script.write_text(script_body, encoding="utf-8")

        # Symlink script must be rejected by O_NOFOLLOW.
        sym_script = tmp_path / "link.sh"
        sym_script.symlink_to(script)
        with pytest.raises(IphoneBridgeError, match="Failed to open guest script"):
            bridge.run_guest_script(sym_script)

        # Single-call stdin-streamed execution with arguments.
        ssh.run_bytes.return_value = _completed_bytes(stdout=b"script output\n")
        out = bridge.run_guest_script(script, args=("--boot", "arg with space"), timeout=90.0)
        assert out == "script output\n"
        ssh.run.assert_not_called()
        ssh.copy_to_guest.assert_not_called()
        ssh.run_bytes.assert_called_once_with(
            "bash -s -- --boot 'arg with space'",
            stdin_bytes=script_body.encode("utf-8"),
            timeout=90.0,
        )

        # Remote SshError propagates directly.
        ssh.reset_mock()
        ssh.run_bytes.side_effect = SshError("script boom")
        with pytest.raises(SshError, match="script boom"):
            bridge.run_guest_script(script, args=("--boot",))


class TestWave4IphoneDuoTimeoutAndDebloatHardening:
    SAMPLE_DUO_ENUMERATE = """\
Connected Screens:
(1) LCD:
    Screen ID: 1
    Name: LCD
    Unique ID: 768F4CAA-6A88-4016-9D58-0E175AAFB4BE
    Device Name: primary
    Seed: 1
    Screen Type: Integrated
    Pixel Size: {1398, 2034}
    Dot Pitch: 460
    Preferred UI Scale: 3
    Pixel Format: 'BGRA'
    Colorspace: DCI-P3
(3) LCD-1:
    Screen ID: 3
    Name: LCD-1
    Unique ID: E7B67C20-0B27-4507-8572-B4D74D879272
    Device Name: primary-1
    Seed: 3
    Screen Type: Integrated
    Pixel Size: {2007, 2853}
    Dot Pitch: 460
    Preferred UI Scale: 3
    Pixel Format: 'BGRA'
    Colorspace: sRGB
(4) TV Out:
    Screen ID: 4
    Name: TV Out
    Unique ID: 11111111-2222-3333-4444-555555555555
    Device Name: tvout
    Screen Type: TVOut
    Pixel Size: {1920, 1080}
    Preferred UI Scale: 1
    Colorspace: sRGB
(5) CarPlay:
    Screen ID: 5
    Name: CarPlay
    Device Name: carplay
    Screen Type: CarPlay
    Pixel Size: {800, 480}
(6) Scene:
    Screen ID: 6
    Name: Scene
    Device Name: scene
    Screen Type: Scene
    Pixel Size: {0, 0}

Connected Ports:
(9) Ignored Port:
    Screen ID: 9
    Screen Type: Integrated
    Pixel Size: {100, 100}
"""

    def test_parse_simctl_io_displays_and_validate_selector(self) -> None:
        from simbox.iphone import parse_simctl_io_displays, validate_display_selector

        displays = parse_simctl_io_displays(self.SAMPLE_DUO_ENUMERATE)
        assert len(displays) == 5
        cover, inner, tv, carplay, scene = displays
        assert cover.screen_id == "1"
        assert cover.name == "LCD"
        assert cover.device_name == "primary"
        assert cover.screen_type == "Integrated"
        assert (cover.width, cover.height) == (1398, 2034)
        assert cover.scale == 3
        assert cover.colorspace == "DCI-P3"
        assert cover.unique_id == "768F4CAA-6A88-4016-9D58-0E175AAFB4BE"
        assert cover.role == "cover"

        assert inner.screen_id == "3"
        assert inner.name == "LCD-1"
        assert inner.device_name == "primary-1"
        assert (inner.width, inner.height) == (2007, 2853)
        assert inner.colorspace == "sRGB"
        assert inner.role == "inner"

        assert tv.screen_type == "TVOut" and tv.role is None
        assert carplay.screen_type == "CarPlay" and carplay.role is None
        assert scene.screen_type == "Scene" and scene.role is None
        assert parse_simctl_io_displays("") == []

        for good in ("1", "3", "cover", "inner", "internal", "external", "primary-1", "all"):
            assert validate_display_selector(good) == good
        for bad in ("", "-1", "--display=1", "a b", "a;rm", "../etc", "id\x00", "a\nb"):
            with pytest.raises(IphoneBridgeError, match="Invalid display selector"):
                validate_display_selector(bad)

    @staticmethod
    def _watchdog_env(tmp_path: Path) -> dict[str, str]:
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(tmp_path),
            "LC_ALL": "C",
            "TMPDIR": str(tmp_path),
        }
        # The generated command launches another bash -c. Launcher options do not
        # propagate, and native Bash 3.2 already has the intended semantics.
        if _bash_supports_compat32(_bash_executable()):
            env["BASH_COMPAT"] = "3.2"
        return env

    @staticmethod
    @contextlib.contextmanager
    def _watchdog_process(command: str, env: dict[str, str]) -> Iterator[subprocess.Popen[str]]:
        proc = subprocess.Popen(
            _bash_compat32_argv("-c", command),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        try:
            yield proc
        finally:
            # A descendant can hold the pipes open even after the wrapper exits.
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5)
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()

    def _run_watchdog(self, command: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        with self._watchdog_process(command, env) as proc:
            stdout, stderr = proc.communicate(timeout=10)
            return subprocess.CompletedProcess(proc.args, proc.returncode, stdout, stderr)

    @staticmethod
    def _assert_leaf_exited(stdout: str, pid: int) -> None:
        # The leaf identifies itself on the captured pipe before exec'ing sleep.
        # communicate() cannot see EOF while a running or stopped sleep holds
        # that writer. A dead, unreaped orphan has already closed it.
        assert pid > 0
        assert stdout == f"leaf {pid}\n"

    def test_wrap_guest_timeout_compat32_success(self, tmp_path: Path) -> None:
        # Validation rejects invalid inputs.
        with pytest.raises(IphoneBridgeError):
            wrap_guest_timeout("", 5.0)
        with pytest.raises(IphoneBridgeError):
            wrap_guest_timeout("echo hi\x00", 5.0)
        for bad_to in (0, -1, True, float("nan"), float("inf"), 10**400):
            with pytest.raises(SshError):
                wrap_guest_timeout("echo hi", bad_to)  # type: ignore[arg-type]

        base_env = self._watchdog_env(tmp_path)
        # Fast command preserves stdout and exit code cleanly under bash -O compat32.
        if "BASH_COMPAT" in base_env:
            probe = self._run_watchdog(wrap_guest_timeout("shopt -q compat32", 5.0), base_env)
            assert probe.returncode == 0, probe.stderr
        wrapped_ok = wrap_guest_timeout("printf 'hello-duo\\n'", 5.0)
        proc_ok = self._run_watchdog(wrapped_ok, base_env)
        assert proc_ok.returncode == 0, proc_ok.stderr
        assert proc_ok.stdout == "hello-duo\n"

        # Non-zero exit code preserved.
        wrapped_rc = wrap_guest_timeout("exit 7", 5.0)
        proc_rc = self._run_watchdog(wrapped_rc, base_env)
        assert proc_rc.returncode == 7

    def test_wrap_guest_timeout_compat32_kill_on_stall(self, tmp_path: Path) -> None:
        # A TERM-ignoring leaf outlives the subprocess deadline unless the watchdog kills it.
        pid_file = tmp_path / "stalled.pid"
        q_pid = shlex.quote(str(pid_file))
        q_tmp = shlex.quote(f"{pid_file}.tmp")
        inner_stall = (
            f"trap '' TERM; printf '%s\\n' \"$$\" > {q_tmp} && mv {q_tmp} {q_pid}; "
            'printf "leaf %s\\n" "$$"; exec sleep 30'
        )
        stall_cmd = f"sh -c {shlex.quote(f'sh -c {shlex.quote(inner_stall)}; true')}"
        wrapped_stall = wrap_guest_timeout(stall_cmd, 1.0)
        proc_stall = self._run_watchdog(wrapped_stall, self._watchdog_env(tmp_path))
        assert proc_stall.returncode == 124
        assert "timed out after 1s" in proc_stall.stderr
        assert pid_file.exists(), "leaf PID file was never written"
        leaf_pid = int(pid_file.read_text(encoding="utf-8").strip())
        self._assert_leaf_exited(proc_stall.stdout, leaf_pid)

    @staticmethod
    def _term_yield_hook(tmp_path: Path) -> str:
        # Simulate descheduling after every successful TERM.
        hook_file = tmp_path / "term_yield_hook.bash"
        hook_file.write_text(
            "kill() {\n"
            '  builtin kill "$@"\n'
            "  local rc=$?\n"
            '  if [[ "$1" == -TERM && $rc == 0 ]]; then\n'
            "    printf 'term\\n' >> \"$TMPDIR/term_observed\"\n"
            "    sleep 0.05\n"
            "  fi\n"
            '  return "$rc"\n'
            "}\n",
            encoding="utf-8",
        )
        return str(hook_file)

    @pytest.mark.parametrize("yield_after_term", [False, True])
    def test_wrap_guest_timeout_compat32_nested(
        self, tmp_path: Path, yield_after_term: bool
    ) -> None:
        env = self._watchdog_env(tmp_path)
        if yield_after_term:
            env["BASH_ENV"] = self._term_yield_hook(tmp_path)
        # Keep the sleep longer than the outer deadline so leaked pipes cannot pass silently.
        nested_cmd = "sh -c \"sh -c 'sleep 30; echo leaked'\""
        wrapped_nested = wrap_guest_timeout(nested_cmd, 1.0)
        proc_nested = self._run_watchdog(wrapped_nested, env)
        if yield_after_term:
            assert (tmp_path / "term_observed").exists()
        assert "timed out after 1s" in proc_nested.stderr
        assert proc_nested.returncode == 124
        assert "leaked" not in proc_nested.stdout

    def test_wrap_guest_timeout_compat32_cancel(self, tmp_path: Path) -> None:
        env_yield = self._watchdog_env(tmp_path)
        env_yield["BASH_ENV"] = self._term_yield_hook(tmp_path)
        ready_marker = tmp_path / "cancel_ready"
        inner_cancel = 'printf ready > "$TMPDIR/cancel_ready"; sleep 30; echo leaked'
        cancel_cmd = f"sh -c {shlex.quote(f'sh -c {shlex.quote(inner_cancel)}')}"
        wrapped_cancel = wrap_guest_timeout(cancel_cmd, 10.0)
        with self._watchdog_process(wrapped_cancel, env_yield) as cancel_proc:
            wait_dl = time.monotonic() + 5.0
            while not ready_marker.exists() and time.monotonic() < wait_dl:
                time.sleep(0.02)
            assert ready_marker.exists(), "nested child never started before cancel"
            cancel_proc.terminate()
            c_out, _c_err = cancel_proc.communicate(timeout=10)
        assert (tmp_path / "term_observed").exists()
        assert cancel_proc.returncode == 143
        assert "leaked" not in c_out

    @pytest.mark.parametrize("stage", ["mid-resume", "post-resume"])
    @pytest.mark.parametrize("ignore_term", [False, True])
    def test_wrap_guest_timeout_compat32_cancel_during_teardown(
        self, tmp_path: Path, stage: str, ignore_term: bool
    ) -> None:
        # Hold the watchdog after resuming the root or the leaf, even when both exit
        # immediately. Only the wrapper forwarding TERM to the watchdog opens the gate.
        resume_hook = tmp_path / "resume_cancel_hook.bash"
        resume_hook.write_text(
            r"""
kill() {
    builtin kill "$@"
    local rc=$?
    if [[ $rc == 0 && "$1" == -TERM && "$2" == "$_sbx_wd" ]]; then
        : > "$TMPDIR/cancelled"
    elif [[ $rc == 0 && "$1" == -CONT && ! -f "$TMPDIR/ready" ]]; then
        printf '%s\n' "$2" >> "$TMPDIR/resumes"
        if [[ "$STAGE" == mid-resume && "$2" == "$_sbx_pid" ]] ||
           [[ "$STAGE" == post-resume && "$2" != "$_sbx_pid" ]]; then
            : > "$TMPDIR/ready"
            local deadline=$((SECONDS + 12))
            while [[ ! -f "$TMPDIR/cancelled" && $SECONDS -lt $deadline ]]; do
                sleep 0.02
            done
            [[ -f "$TMPDIR/cancelled" ]] || : > "$TMPDIR/gate_expired"
        fi
    fi
    return "$rc"
}
""",
            encoding="utf-8",
        )
        case_env = {
            **self._watchdog_env(tmp_path),
            "BASH_ENV": str(resume_hook),
            "STAGE": stage,
        }
        leaf_script = (
            "trap '' TERM; " if ignore_term else ""
        ) + 'printf "%s\\n" "$$" > "$TMPDIR/leaf"; printf "leaf %s\\n" "$$"; exec sleep 15'
        wd_cmd = f"sh -c {shlex.quote(leaf_script)}; echo leaked"
        with self._watchdog_process(wrap_guest_timeout(wd_cmd, 1.0), case_env) as wd_proc:
            ready = tmp_path / "ready"
            deadline = time.monotonic() + 5.0
            while not ready.exists() and wd_proc.poll() is None and time.monotonic() < deadline:
                time.sleep(0.01)
            assert ready.exists(), f"watchdog never reached {stage}"
            leaf_pid = int((tmp_path / "leaf").read_text(encoding="utf-8").strip())
            resumed = (tmp_path / "resumes").read_text(encoding="utf-8").splitlines()
            root_pid = int(resumed[0])
            assert root_pid != leaf_pid
            assert (str(leaf_pid) in resumed) == (stage == "post-resume")
            # The root is the wrapper's own child, which the wrapper waits for.
            deadline = time.monotonic() + 5.0
            while True:
                try:
                    os.kill(root_pid, 0)
                except ProcessLookupError:
                    break
                if time.monotonic() >= deadline:
                    pytest.fail("watchdog wrapper did not reap the guest root")
                time.sleep(0.02)
            wd_proc.terminate()
            wd_out, _wd_err = wd_proc.communicate(timeout=6)
            assert not (tmp_path / "gate_expired").exists()
            assert (tmp_path / "cancelled").exists()
            assert wd_proc.returncode == 143
            assert "leaked" not in wd_out
            self._assert_leaf_exited(wd_out, leaf_pid)

    @pytest.mark.parametrize("fb_mode", ["ps_only", "pkill_only"])
    @pytest.mark.parametrize("ignore_term", [False, True])
    def test_wrap_guest_timeout_compat32_fallback(
        self, tmp_path: Path, fb_mode: str, ignore_term: bool
    ) -> None:
        # Fallback path regression: without `pgrep` (both `ps`-only and `pkill`-only PATH),
        # normal and TERM-ignoring children are cleanly killed (never left stopped in state T
        # or leaking output). Resolve tools strictly from fixed system directories.
        fb_bins = tmp_path / f"fb_bins_{fb_mode}"
        fb_bins.mkdir()
        req_bins = ["bash", "sh", "sleep", "rm", "mktemp"]
        if fb_mode == "ps_only":
            req_bins.append("ps")
        else:
            req_bins.append("pkill")
        resolved_bins = {b: _resolve_system_tool(b) for b in req_bins}
        missing_bins = [b for b, target in resolved_bins.items() if target is None]
        if missing_bins:
            pytest.skip(
                f"Missing required system tools for {fb_mode} fallback check: "
                f"{', '.join(missing_bins)}"
            )
        for b, target in resolved_bins.items():
            assert target is not None
            (fb_bins / b).symlink_to(target)
        fb_env = {**self._watchdog_env(tmp_path), "PATH": str(fb_bins)}
        leaf_file = tmp_path / f"leaf_{fb_mode}_{ignore_term}"
        child_script = (
            ("trap '' TERM; " if ignore_term else "")
            + 'printf "%s\\n" "$$" > "$TMPDIR/'
            + leaf_file.name
            + '"; printf "leaf %s\\n" "$$"; exec sleep 15'
        )
        fb_cmd = f"sh -c {shlex.quote(child_script)}; echo leaked"
        with self._watchdog_process(wrap_guest_timeout(fb_cmd, 1.0), fb_env) as fb_proc:
            fb_out, fb_err = fb_proc.communicate(timeout=8)
            assert fb_proc.returncode == 124
            assert "leaked" not in fb_out
            assert "timed out" in fb_err
            assert leaf_file.exists()
            fb_leaf_pid = int(leaf_file.read_text(encoding="utf-8").strip())
            self._assert_leaf_exited(fb_out, fb_leaf_pid)

    def test_wrap_guest_timeout_compat32_bad_tmpdir(self, tmp_path: Path) -> None:
        # Bad TMPDIR falls back to /tmp and still returns exit 124 on timeout.
        env_bad_tmp = {
            **self._watchdog_env(tmp_path),
            "TMPDIR": str(tmp_path / "nonexistent_tmpdir_does_not_exist"),
        }
        wrapped_bad_tmp = wrap_guest_timeout("sleep 30", 1.0)
        proc_bad_tmp = self._run_watchdog(wrapped_bad_tmp, env_bad_tmp)
        assert proc_bad_tmp.returncode == 124
        assert "timed out after 1s" in proc_bad_tmp.stderr

    def test_iphone_duo_displays_posture_screenshot_fallback_all_and_open_ui(
        self, tmp_path: Path
    ) -> None:
        ssh = MagicMock(spec=GuestSshClient)
        bridge = IphoneBridge(ssh)
        valid_png = _minimal_valid_png()

        # 1. list_displays & set_display_power (resolving 'inner' -> screen_id '3')
        ssh.run.side_effect = [
            _completed(self.SAMPLE_DUO_ENUMERATE),
            _completed(self.SAMPLE_DUO_ENUMERATE),
            _completed(""),
        ]
        displays = bridge.list_displays(SAMPLE_UDID)
        assert len(displays) == 5
        assert ssh.run.call_args_list[0].kwargs["retry_on_stale_mux"] is True

        msg = bridge.set_display_power(SAMPLE_UDID, "inner", True)
        assert "3" in msg and "on" in msg
        power_cmd = ssh.run.call_args_list[2].args[0]
        assert f"xcrun simctl io {SAMPLE_UDID} screenConfig --display=3 power on" in power_cmd

        with pytest.raises(IphoneBridgeError, match="power must be a boolean"):
            bridge.set_display_power(SAMPLE_UDID, "1", "on")  # type: ignore[arg-type]

        # 2. set_posture ('unfolded' waits for bootstatus, then turns inner ON before cover OFF!)
        ssh.reset_mock()
        ssh.run.side_effect = [
            _completed(""),
            _completed(self.SAMPLE_DUO_ENUMERATE),
            _completed(""),
            _completed(""),
        ]
        with patch("simbox.iphone._sleep") as mock_sleep:
            posture_msg = bridge.set_posture(SAMPLE_UDID, "unfolded")
        assert "unfolded" in posture_msg
        assert f"bootstatus {SAMPLE_UDID} -b" in ssh.run.call_args_list[0].args[0]
        assert "screenConfig --display=3 power on" in ssh.run.call_args_list[2].args[0]
        assert "screenConfig --display=1 power off" in ssh.run.call_args_list[3].args[0]
        mock_sleep.assert_called_once_with(1.0)

        # set_posture rejects invalid posture and single-display simulators.
        with pytest.raises(IphoneBridgeError, match="Invalid posture"):
            bridge.set_posture(SAMPLE_UDID, "half")
        ssh.reset_mock(side_effect=True)
        ssh.run.side_effect = [
            _completed(""),
            _completed(
                "Connected Screens:\n(1) LCD:\n    Screen ID: 1\n    Screen Type: Integrated\n"
            ),
        ]
        with pytest.raises(IphoneBridgeError, match="does not expose both 'cover' and 'inner'"):
            bridge.set_posture(SAMPLE_UDID, "folded")

        # 3. screenshot multi-display ambiguity fallback retries with cover display ('1').
        ssh.reset_mock()
        shot_calls: list[str] = []

        def fake_stream(cmd: str, dest: Path, *, max_bytes: int, timeout: float) -> int:
            shot_calls.append(cmd)
            if len(shot_calls) == 1:
                raise SshError(
                    "SSH command failed (exit 22): Cannot choose between 2 displays. "
                    "Specify one with --display"
                )
            dest.write_bytes(valid_png)
            return len(valid_png)

        ssh.run_stdout_to_file.side_effect = fake_stream
        ssh.run.side_effect = [
            _completed(""),  # remote rm cleanup after first failure
            _completed(self.SAMPLE_DUO_ENUMERATE),  # list_displays fallback
        ]
        out_fallback = tmp_path / "duo-auto.png"
        saved_fb = bridge.screenshot(SAMPLE_UDID, out_fallback, timeout=25.0)
        assert saved_fb == out_fallback.resolve()
        assert len(shot_calls) == 2
        assert "--display=" not in shot_calls[0]
        assert "--display=1 " in shot_calls[1]
        assert ssh.run_stdout_to_file.call_args.kwargs["timeout"] == 35.0
        assert "bash -c " in shot_calls[0]
        assert "simbox: guest command timed out" in shot_calls[0]

        # Explicit display does NOT fallback on error.
        ssh.reset_mock(side_effect=True)
        ssh.run_stdout_to_file.side_effect = SshError(
            "Cannot choose between 2 displays. Specify one with --display"
        )
        ssh.run.return_value = _completed("")
        with pytest.raises(SshError, match="Cannot choose between"):
            bridge.screenshot(SAMPLE_UDID, tmp_path / "explicit.png", display="3")

        # 4. screenshot_all captures every Integrated display atomically.
        ssh.reset_mock(side_effect=True)
        ssh.run.return_value = _completed(self.SAMPLE_DUO_ENUMERATE)
        all_cmds: list[str] = []

        def fake_stream_ok(cmd: str, dest: Path, *, max_bytes: int, timeout: float) -> int:
            all_cmds.append(cmd)
            dest.write_bytes(valid_png)
            return len(valid_png)

        ssh.run_stdout_to_file.side_effect = fake_stream_ok
        captures = bridge.screenshot_all(SAMPLE_UDID, tmp_path / "duo.png", timeout=30.0)
        assert len(captures) == 2
        assert captures[0][0].role == "cover"
        assert captures[0][1] == (tmp_path / "duo-cover.png").resolve()
        assert captures[1][0].role == "inner"
        assert captures[1][1] == (tmp_path / "duo-inner.png").resolve()
        assert "--display=1 " in all_cmds[0]
        assert "--display=3 " in all_cmds[1]

        # screenshot_all rejects directory output path.
        with pytest.raises(IphoneBridgeError, match="not a directory"):
            bridge.screenshot_all(SAMPLE_UDID, tmp_path)

        # screenshot_all is atomic: 2nd display failure leaves 1st display path absent/untouched
        # and cleans up all staged sibling temp files.
        atomic_dir = tmp_path / "atomic_shots"
        atomic_dir.mkdir()
        existing_cover = atomic_dir / "keep-cover.png"
        existing_cover.write_bytes(b"ORIGINAL-COVER-BYTES")
        ssh.reset_mock(side_effect=True)
        ssh.run.return_value = _completed(self.SAMPLE_DUO_ENUMERATE)
        fail2_calls = 0

        def fake_stream_fail_second(cmd: str, dest: Path, *, max_bytes: int, timeout: float) -> int:
            nonlocal fail2_calls
            fail2_calls += 1
            if fail2_calls == 1:
                dest.write_bytes(valid_png)
                return len(valid_png)
            raise SshError("2nd display boom")

        ssh.run_stdout_to_file.side_effect = fake_stream_fail_second
        with pytest.raises(SshError, match="2nd display boom"):
            bridge.screenshot_all(SAMPLE_UDID, atomic_dir / "keep.png", timeout=30.0)
        assert existing_cover.read_bytes() == b"ORIGINAL-COVER-BYTES"
        assert not (atomic_dir / "keep-inner.png").exists()
        assert list(atomic_dir.glob(".simbox-shot-*")) == []

        # Also when 1st target did not exist, 2nd display failure leaves 1st target absent.
        fail2_calls = 0
        with pytest.raises(SshError, match="2nd display boom"):
            bridge.screenshot_all(SAMPLE_UDID, atomic_dir / "fresh.png", timeout=30.0)
        assert not (atomic_dir / "fresh-cover.png").exists()
        assert not (atomic_dir / "fresh-inner.png").exists()
        assert list(atomic_dir.glob(".simbox-shot-*")) == []

        # screenshot_all rejects pre-existing symlink at <stem>-cover.png.
        sym_dir = tmp_path / "sym_shots"
        sym_dir.mkdir()
        victim = tmp_path / "victim.png"
        victim.write_bytes(b"DO-NOT-OVERWRITE")
        (sym_dir / "shot-cover.png").symlink_to(victim)
        ssh.reset_mock(side_effect=True)
        ssh.run.return_value = _completed(self.SAMPLE_DUO_ENUMERATE)
        with pytest.raises(IphoneBridgeError, match="symlink"):
            bridge.screenshot_all(SAMPLE_UDID, sym_dir / "shot.png", timeout=30.0)
        ssh.run_stdout_to_file.assert_not_called()
        assert victim.read_bytes() == b"DO-NOT-OVERWRITE"

        # screenshot_all rejects pre-existing directory at <stem>-cover.png.
        dir_target = tmp_path / "dir_shots"
        dir_target.mkdir()
        (dir_target / "shot-cover.png").mkdir()
        with pytest.raises(IphoneBridgeError, match="not a directory"):
            bridge.screenshot_all(SAMPLE_UDID, dir_target / "shot.png", timeout=30.0)
        ssh.run_stdout_to_file.assert_not_called()

        # screenshot_all rejects >255-byte derived filename upfront.
        long_stem = "a" * 250
        with pytest.raises(IphoneBridgeError, match="exceeds 255 bytes"):
            bridge.screenshot_all(SAMPLE_UDID, tmp_path / f"{long_stem}.png", timeout=30.0)
        ssh.run_stdout_to_file.assert_not_called()

        # 5. open_ui checks xcode-select DeviceHub.app ahead of hardcoded path,
        # falls back to launchctl asuser, and propagates failure when both fail.
        ssh.reset_mock(side_effect=True)
        ssh.run.return_value = _completed(
            "Opened /Applications/Xcode.app/Contents/Applications/DeviceHub.app\n"
        )
        ui_msg = bridge.open_ui(SAMPLE_UDID)
        assert "DeviceHub.app" in ui_msg
        ui_cmd = ssh.run.call_args.args[0]
        assert ui_cmd.index("DeviceHub.app") < ui_cmd.index("Simulator.app")
        assert ui_cmd.index("$XDP/../Applications/DeviceHub.app") < ui_cmd.index(
            "/Applications/Xcode.app/Contents/Applications/DeviceHub.app"
        )
        assert ui_cmd.index("$XDP/Applications/Simulator.app") < ui_cmd.index(
            "/Applications/Xcode.app/Contents/Developer/Applications/Simulator.app"
        )
        assert "launchctl asuser" in ui_cmd
        assert f"-CurrentDeviceUDID {SAMPLE_UDID}" in ui_cmd

        # Execute the exact open_ui guest shell command when BOTH open and launchctl fail:
        # must exit non-zero and NOT print "Opened ...".
        ui_bin = tmp_path / "ui_fail_bin"
        ui_bin.mkdir()
        fake_xcode = tmp_path / "FakeXcode.app" / "Contents"
        (fake_xcode / "Applications" / "DeviceHub.app").mkdir(parents=True)
        (fake_xcode / "Developer").mkdir(parents=True)
        (ui_bin / "xcode-select").write_text(
            f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(str(fake_xcode / 'Developer'))}\n",
            encoding="utf-8",
        )
        (ui_bin / "xcode-select").chmod(0o755)
        (ui_bin / "open").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (ui_bin / "open").chmod(0o755)
        (ui_bin / "stat").write_text("#!/bin/sh\nprintf 'simbox\\n'\n", encoding="utf-8")
        (ui_bin / "stat").chmod(0o755)
        (ui_bin / "sudo").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (ui_bin / "sudo").chmod(0o755)
        (ui_bin / "launchctl").write_text("#!/bin/sh\nexit 42\n", encoding="utf-8")
        (ui_bin / "launchctl").chmod(0o755)
        ui_fail_proc = subprocess.run(
            _bash_compat32_argv("-c", ui_cmd),
            capture_output=True,
            text=True,
            env=_controlled_bash_env(ui_bin),
            timeout=10,
            check=False,
        )
        assert ui_fail_proc.returncode == 42
        assert "Opened" not in ui_fail_proc.stdout

        # And when SSH surfaces that non-zero exit as SshError, open_ui() propagates it.
        ssh.reset_mock(side_effect=True)
        ssh.run.side_effect = SshError("SSH command failed (exit 42)")
        with pytest.raises(SshError, match="exit 42"):
            bridge.open_ui(SAMPLE_UDID)

    def _make_wave4_debloat_stub_env(
        self,
        tmp_path: Path,
        case_name: str,
        *,
        xcrun_body: str,
        sp_body: str | None,
        timeout_secs: str = "1",
    ) -> tuple[dict[str, str], Path]:
        bin_dir = tmp_path / f"bin_{case_name}"
        bin_dir.mkdir(parents=True)
        call_log = tmp_path / f"calls_{case_name}.log"
        call_log.write_text("", encoding="utf-8")

        for tool in ("mdutil", "defaults", "pmset", "sysctl", "launchctl", "sudo"):
            stub = bin_dir / tool
            if tool == "sudo":
                stub.write_text(
                    f'#!/bin/sh\nif [ "$1" = "-n" ]; then shift; fi\n'
                    f'if [ "$1" = "true" ]; then exit 0; fi\n'
                    f'echo "sudo $*" >> {shlex.quote(str(call_log))}\n'
                    f'exec "$@"\n',
                    encoding="utf-8",
                )
            elif tool == "sysctl":
                stub.write_text("#!/bin/sh\necho 4\n", encoding="utf-8")
            else:
                stub.write_text(
                    f'#!/bin/sh\necho "{tool} $*" >> {shlex.quote(str(call_log))}\nexit 0\n',
                    encoding="utf-8",
                )
            stub.chmod(0o755)

        xcrun_stub = bin_dir / "xcrun"
        xcrun_stub.write_text(xcrun_body, encoding="utf-8")
        xcrun_stub.chmod(0o755)

        if sp_body is not None:
            sp_stub = bin_dir / "system_profiler"
            sp_stub.write_text(sp_body, encoding="utf-8")
            sp_stub.chmod(0o755)

        env = _controlled_bash_env(bin_dir)
        env["SIMBOX_SIMCTL_TIMEOUT_SECS"] = timeout_secs
        env["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / f"etc_ssh_{case_name}")
        env["SIMBOX_GUEST_STATE_DIR"] = str(tmp_path / f"state_{case_name}")
        return env, call_log

    @staticmethod
    def _read_debloat_script() -> str:
        resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        with importlib.resources.as_file(resource) as script_path:
            return script_path.read_text(encoding="utf-8")

    def test_debloat_script_wave4_headless_timeout_and_macos27_daemons(
        self, tmp_path: Path
    ) -> None:
        script_text = self._read_debloat_script()

        # Case 1: Hung `xcrun simctl list devices booted` times out cleanly (never hangs)
        # AND headless VM (zero audio devices) disables audiomxd + new macOS 27 daemons.
        env_headless, log_headless = self._make_wave4_debloat_stub_env(
            tmp_path,
            "headless_timeout",
            xcrun_body="#!/bin/sh\nsleep 30\n",
            sp_body="#!/bin/sh\nprintf 'Audio:\\n\\n    Devices:\\n'\nexit 0\n",
            timeout_secs="1",
        )
        proc1 = subprocess.run(
            _bash_compat32_argv("-s", "--"),
            input=script_text,
            capture_output=True,
            text=True,
            env=env_headless,
            timeout=15,
            check=False,
        )
        assert proc1.returncode == 0, proc1.stderr
        assert "sim:daemons (simctl list devices booted timed out)" in proc1.stdout
        calls1 = log_headless.read_text(encoding="utf-8")
        calls1_lines = calls1.splitlines()
        cur_uid = os.getuid()
        for svc in (
            "com.apple.spotlightknowledged",
            "com.apple.visualintelligenced",
            "com.apple.tipsd",
            "com.apple.ap.adprivacyd",
            "com.apple.corespeechd",
            "com.apple.intelligenceplatformd",
            "com.apple.financed",
        ):
            assert f"launchctl disable user/{cur_uid}/{svc}" in calls1_lines
        for sys_svc in (
            "com.apple.SubmitDiagInfo",
            "com.apple.corespeechd_system",
            "com.apple.modelcatalogd",
            "com.apple.triald.system",
            "com.apple.audiomxd",
        ):
            assert f"launchctl disable system/{sys_svc}" in calls1_lines
        assert "  + macos:disable:com.apple.audiomxd" in proc1.stdout

    def test_debloat_script_wave4_conditional_audiomxd_fail_closed(self, tmp_path: Path) -> None:
        script_text = self._read_debloat_script()

        # Case 2: Audio hardware present -> audiomxd MUST stay 100% untouched!
        env_audio, log_audio = self._make_wave4_debloat_stub_env(
            tmp_path,
            "audio_present",
            xcrun_body="#!/bin/sh\nexit 0\n",
            sp_body=(
                "#!/bin/sh\n"
                "printf 'Audio:\\n    Devices:\\n        Apple Virtual Sound Device:\\n"
                "            Output Channels: 2\\n            Transport: Virtual\\n'\n"
                "exit 0\n"
            ),
            timeout_secs="1",
        )
        proc2 = subprocess.run(
            _bash_compat32_argv("-s", "--", "--no-sim-tune"),
            input=script_text,
            capture_output=True,
            text=True,
            env=env_audio,
            timeout=15,
            check=False,
        )
        assert proc2.returncode == 0, proc2.stderr
        assert "com.apple.audiomxd" not in log_audio.read_text(encoding="utf-8")
        assert "audiomxd" not in proc2.stdout

        # Case 3: system_profiler fails -> fail closed, audiomxd untouched!
        env_sp_fail, log_sp_fail = self._make_wave4_debloat_stub_env(
            tmp_path,
            "sp_fail",
            xcrun_body="#!/bin/sh\nexit 0\n",
            sp_body="#!/bin/sh\nexit 1\n",
            timeout_secs="1",
        )
        proc3 = subprocess.run(
            _bash_compat32_argv("-s", "--", "--no-sim-tune"),
            input=script_text,
            capture_output=True,
            text=True,
            env=env_sp_fail,
            timeout=15,
            check=False,
        )
        assert proc3.returncode == 0, proc3.stderr
        assert "com.apple.audiomxd" not in log_sp_fail.read_text(encoding="utf-8")

        # Case 3b: Non-English localized system_profiler output -> fail closed, audiomxd untouched!
        env_sp_l10n, log_sp_l10n = self._make_wave4_debloat_stub_env(
            tmp_path,
            "sp_l10n",
            xcrun_body="#!/bin/sh\nexit 0\n",
            sp_body="#!/bin/sh\nprintf 'Audio:\\n\\n    Geräte:\\n'\nexit 0\n",
            timeout_secs="1",
        )
        proc3b = subprocess.run(
            _bash_compat32_argv("-s", "--", "--no-sim-tune"),
            input=script_text,
            capture_output=True,
            text=True,
            env=env_sp_l10n,
            timeout=15,
            check=False,
        )
        assert proc3b.returncode == 0, proc3b.stderr
        assert "com.apple.audiomxd" not in log_sp_l10n.read_text(encoding="utf-8")

        # Case 3c: Minimal audio device entry without English fields -> fail closed!
        env_sp_min, log_sp_min = self._make_wave4_debloat_stub_env(
            tmp_path,
            "sp_minimal_dev",
            xcrun_body="#!/bin/sh\nexit 0\n",
            sp_body=(
                "#!/bin/sh\n"
                "printf 'Audio:\\n\\n    Devices:\\n\\n        VirtIO Sound:\\n'\n"
                "exit 0\n"
            ),
            timeout_secs="1",
        )
        proc3c = subprocess.run(
            _bash_compat32_argv("-s", "--", "--no-sim-tune"),
            input=script_text,
            capture_output=True,
            text=True,
            env=env_sp_min,
            timeout=15,
            check=False,
        )
        assert proc3c.returncode == 0, proc3c.stderr
        assert "com.apple.audiomxd" not in log_sp_min.read_text(encoding="utf-8")

        # Case 3d: Warning/extra line alongside Audio:/Devices: -> fail closed!
        env_sp_warn, log_sp_warn = self._make_wave4_debloat_stub_env(
            tmp_path,
            "sp_warn",
            xcrun_body="#!/bin/sh\nexit 0\n",
            sp_body=(
                "#!/bin/sh\n"
                "printf 'Warning: audio service busy\\nAudio:\\n\\n    Devices:\\n'\n"
                "exit 0\n"
            ),
            timeout_secs="1",
        )
        proc3d = subprocess.run(
            _bash_compat32_argv("-s", "--", "--no-sim-tune"),
            input=script_text,
            capture_output=True,
            text=True,
            env=env_sp_warn,
            timeout=15,
            check=False,
        )
        assert proc3d.returncode == 0, proc3d.stderr
        assert "com.apple.audiomxd" not in log_sp_warn.read_text(encoding="utf-8")

    def test_debloat_script_wave4_spawn_timeout(self, tmp_path: Path) -> None:
        script_text = self._read_debloat_script()

        # Case 4: Hung `xcrun simctl spawn` on one daemon reports `(timed out)` cleanly.
        env_spawn_to, _ = self._make_wave4_debloat_stub_env(
            tmp_path,
            "spawn_timeout",
            xcrun_body=(
                "#!/bin/sh\n"
                'if [ "$2" = "spawn" ] && [ "$6" = "user/foreground/com.apple.mediaanalysisd" ]; '
                "then sleep 30; fi\nexit 0\n"
            ),
            sp_body=None,
            timeout_secs="1",
        )
        proc4 = subprocess.run(
            _bash_compat32_argv("-s", "--", "--sim-udid", SAMPLE_UDID),
            input=script_text,
            capture_output=True,
            text=True,
            env=env_spawn_to,
            timeout=20,
            check=False,
        )
        assert proc4.returncode == 0, proc4.stderr
        assert f"sim:{SAMPLE_UDID}:com.apple.mediaanalysisd (timed out)" in proc4.stdout
        assert f"sim:{SAMPLE_UDID}:com.apple.photoanalysisd" in proc4.stdout

    def test_debloat_script_wave4_nested_grandchild_timeout(self, tmp_path: Path) -> None:
        script_text = self._read_debloat_script()

        # Case 5: Multi-level grandchild `sh -c "sh -c 'sleep 8; echo leaked'"` under
        # debloat-macos.sh run_with_timeout + bad TMPDIR returns 124 in ~1-3s (NOT 8s!).
        env_nested, _ = self._make_wave4_debloat_stub_env(
            tmp_path,
            "nested_grandchild",
            xcrun_body="#!/bin/sh\nsh -c 'sh -c \"sleep 8; echo leaked\"'\n",
            sp_body=None,
            timeout_secs="1",
        )
        env_nested["TMPDIR"] = str(tmp_path / "nonexistent_debloat_tmpdir")
        t_nested = time.monotonic()
        proc5 = subprocess.run(
            _bash_compat32_argv("-s", "--"),
            input=script_text,
            capture_output=True,
            text=True,
            env=env_nested,
            timeout=15,
            check=False,
        )
        elapsed_debloat_nested = time.monotonic() - t_nested
        assert proc5.returncode == 0, proc5.stderr
        assert "sim:daemons (simctl list devices booted timed out)" in proc5.stdout
        assert "leaked" not in proc5.stdout
        assert elapsed_debloat_nested < 5.0, (
            f"debloat-macos.sh nested grandchild hung for {elapsed_debloat_nested:.2f}s"
        )

    def test_debloat_script_wave4_sigterm_cleanup(self, tmp_path: Path) -> None:
        script_text = self._read_debloat_script()

        # Case 6: SIGTERM during debloat-macos.sh `xcrun simctl list` exits promptly and
        # leaks ZERO `.simbox-to.*` temp files!
        sig_tmpdir = tmp_path / "sig_tmpdir"
        sig_tmpdir.mkdir()
        ready_file = tmp_path / "simctl_ready"
        q_ready = shlex.quote(str(ready_file))
        q_ready_tmp = shlex.quote(f"{ready_file}.tmp")
        env_sig, _ = self._make_wave4_debloat_stub_env(
            tmp_path,
            "sigterm_cleanup",
            xcrun_body=(
                f"#!/bin/sh\n"
                f"printf 'ready\\n' > {q_ready_tmp} && mv {q_ready_tmp} {q_ready}\n"
                f"sleep 30\n"
            ),
            sp_body=None,
            timeout_secs="30",
        )
        env_sig["TMPDIR"] = str(sig_tmpdir)
        proc_sig = subprocess.Popen(
            _bash_compat32_argv("-s", "--"),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env_sig,
        )
        try:
            assert proc_sig.stdin is not None
            proc_sig.stdin.write(script_text)
            proc_sig.stdin.close()
            proc_sig.stdin = None
            deadline_ready = time.monotonic() + 10.0
            while not ready_file.exists() and time.monotonic() < deadline_ready:
                assert proc_sig.poll() is None, "debloat script exited before simctl ready"
                time.sleep(0.05)
            assert ready_file.exists(), "xcrun stub never signaled readiness"
            t_sig = time.monotonic()
            proc_sig.send_signal(signal.SIGTERM)
            _out_sig, _err_sig = proc_sig.communicate(timeout=10)
            elapsed_sig = time.monotonic() - t_sig
            assert proc_sig.returncode in (143, -signal.SIGTERM)
            assert elapsed_sig < 5.0, f"SIGTERM cleanup took {elapsed_sig:.2f}s"
            assert list(sig_tmpdir.glob(".simbox-to.*")) == []
        finally:
            if proc_sig.poll() is None:
                proc_sig.kill()
                proc_sig.wait(timeout=5)

    def test_debloat_watchdog_zero_orphan_sleeps_exit_125_and_mktemp_signal_cleanup(
        self, tmp_path: Path
    ) -> None:
        """Verify debloat run_with_timeout leaves 0 orphaned sleeps, exits 125 consistently on
        mktemp failure, and cleans up TIMEOUT_WORK_DIR if signaled during workspace creation."""
        script_text = self._read_debloat_script()
        lines = script_text.splitlines()
        idx_vars = next(i for i, line in enumerate(lines) if line.startswith("TIMEOUT_WORK_DIR="))
        idx_tree = next(i for i, line in enumerate(lines) if line.startswith("_sbx_collect_tree()"))
        idx_traps_end = (
            next(i for i, line in enumerate(lines) if line == "install_signal_traps") + 1
        )
        preamble = "\n".join(
            [
                "set -euo pipefail",
                "UI_STATE_TMP=''",
                "UI_STATE_LOCK_DIR=''",
                "SSHD_VALIDATION_PENDING=0",
                "SSHD_STAGE_TMP=''",
                "SSHD_PRESERVE_BACKUP=0",
                "SSHD_BACKUP_TMP=''",
                "SSHD_LOCK_DIR=''",
                "cleanup_ui_state_temps() { :; }",
                "cleanup_sshd_temps() { :; }",
                *lines[idx_vars : idx_vars + 8],
                *lines[idx_tree:idx_traps_end],
            ]
        )

        probe_tmpdir = tmp_path / "orphan_probe_tmp"
        probe_tmpdir.mkdir()
        # Model cancellation before Bash resets the parent's traps in the watchdog.
        # Even if the inherited EXIT trap runs, the parent must still own its capture.
        capture_probe = subprocess.run(
            _bash_compat32_argv("-s"),
            input=preamble
            + """
_ensure_timeout_work_dir
TIMEOUT_OUT_FILE="$TIMEOUT_WORK_DIR/out.1"
printf 'booted\\n' > "$TIMEOUT_OUT_FILE"
(trap cleanup_temps EXIT; :)
cat -- "$TIMEOUT_OUT_FILE"
""",
            capture_output=True,
            text=True,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TMPDIR": str(probe_tmpdir)},
            timeout=15,
            check=False,
        )
        assert capture_probe.returncode == 0, capture_probe.stderr
        assert capture_probe.stdout == "booted\n"
        assert list(probe_tmpdir.iterdir()) == []

        # 1. Subreaper child probe: 60 fast commands must leave ZERO live orphaned sleeps.
        subreaper_py = (
            "import ctypes, os, subprocess, sys\n"
            "from pathlib import Path\n"
            "libc = ctypes.CDLL('libc.so.6')\n"
            "assert libc.prctl(36, 1, 0, 0, 0) == 0\n"
            "harness = Path(sys.argv[1]).read_text(encoding='utf-8')\n"
            "p = subprocess.run(\n"
            "    ['bash', '-O', 'compat32', '-s'],\n"
            "    input=harness,\n"
            "    env={'PATH': '/usr/bin:/bin', 'TMPDIR': sys.argv[2]},\n"
            "    capture_output=True, text=True, timeout=20,\n"
            ")\n"
            "assert p.returncode == 0, p.stderr\n"
            "me = os.getpid()\n"
            "orphans = []\n"
            "for entry in os.listdir('/proc'):\n"
            "    if not entry.isdigit(): continue\n"
            "    try:\n"
            "        st = Path(f'/proc/{entry}/stat').read_text()\n"
            "        rp = st.rfind(')')\n"
            "        fields = st[rp+2:].split()\n"
            "        if int(fields[1]) == me and fields[0] != 'Z':\n"
            "            orphans.append((int(entry), st[st.find('(')+1:rp]))\n"
            "    except OSError:\n"
            "        pass\n"
            "assert orphans == [], f'Live orphaned descendants: {orphans}'\n"
        )
        orphan_harness = tmp_path / "orphan_harness.sh"
        orphan_harness.write_text(
            preamble + "\nfor _i in $(seq 1 60); do run_with_timeout 5 true; done\ncleanup_temps\n",
            encoding="utf-8",
        )
        if Path("/proc").is_dir():
            sub_proc = subprocess.run(
                [sys.executable, "-c", subreaper_py, str(orphan_harness), str(probe_tmpdir)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            assert sub_proc.returncode == 0, sub_proc.stderr
            assert list(probe_tmpdir.glob(".simbox-to.*")) == []

        # 2. Both run_with_timeout and run_with_timeout_capture return 125 without launching
        #    the wrapped command when both TMPDIR and /tmp mktemp calls fail.
        should_not_run = tmp_path / "never_created"
        fail_mktemp_harness = (
            preamble
            + "\nmktemp() { return 1; }\n"
            + f"rc1=0; run_with_timeout 5 touch {shlex.quote(str(should_not_run))} || rc1=$?\n"
            + "rc2=0; run_with_timeout_capture 5 touch "
            + f"{shlex.quote(str(should_not_run))} || rc2=$?\n"
            + 'printf "rc1=%s rc2=%s\\n" "$rc1" "$rc2"\n'
        )
        fail_proc = subprocess.run(
            _bash_compat32_argv("-s"),
            input=fail_mktemp_harness,
            capture_output=True,
            text=True,
            env={"PATH": "/usr/bin:/bin", "TMPDIR": str(tmp_path)},
            timeout=15,
            check=False,
        )
        assert fail_proc.returncode == 0, fail_proc.stderr
        assert "rc1=125 rc2=125" in fail_proc.stdout
        assert not should_not_run.exists()

        # 3. HUP / INT / TERM arriving during mktemp -d inside _ensure_timeout_work_dir
        #    must still remove the newly created .simbox-to.* directory before exiting.
        #    Reset HUP/INT/TERM to SIG_DFL before execing bash because non-interactive
        #    shells cannot trap a signal inherited as SIG_IGN from a parent runner.
        sig_exec_py = (
            "import os, signal, sys\n"
            "for _s in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):\n"
            "    signal.signal(_s, signal.SIG_DFL)\n"
            "os.execv(sys.argv[1], sys.argv[1:])\n"
        )
        for sig_name, expected_rc in (("HUP", 129), ("INT", 130), ("TERM", 143)):
            sig_dir = tmp_path / f"mktemp_sig_{sig_name}"
            sig_dir.mkdir()
            sig_harness = (
                preamble
                + "\n_real_mktemp=$(command -v mktemp)\n"
                + "mktemp() {\n"
                + '  local d=""\n'
                + '  d="$("$_real_mktemp" "$@")"\n'
                + f'  kill -{sig_name} "$$"\n'
                + '  printf "%s\\n" "$d"\n'
                + "}\n"
                + "run_with_timeout 5 true\n"
            )
            sp = subprocess.run(
                [sys.executable, "-S", "-c", sig_exec_py, *_bash_compat32_argv("-s")],
                input=sig_harness,
                capture_output=True,
                text=True,
                env={"PATH": "/usr/bin:/bin", "TMPDIR": str(sig_dir)},
                timeout=15,
                check=False,
            )
            assert sp.returncode == expected_rc, f"{sig_name}: rc={sp.returncode} err={sp.stderr}"
            assert list(sig_dir.glob(".simbox-to.*")) == []

        # 4. Canceling an already-expired watchdog mid-grace (after the leader exits on
        #    TERM) must still SIGKILL any TERM-ignoring grandchild captured in $_wd_tree.
        grace_dir = tmp_path / "grace_cancel"
        grace_dir.mkdir()
        leader_pid_file = grace_dir / "leader.pid"
        gc_pid_file = grace_dir / "gc.pid"
        grace_script = (
            f"printf '%s\\n' \"$$\" > {shlex.quote(str(leader_pid_file))}\n"
            'sh -c \'trap "" TERM; printf "%s\\n" "$$" > "$1"; exec sleep 30\' '
            f"_ {shlex.quote(str(gc_pid_file))} &\n"
            "exec sleep 30\n"
        )
        grace_cmd = grace_dir / "cmd.sh"
        grace_cmd.write_text("#!/bin/sh\n" + grace_script, encoding="utf-8")
        grace_cmd.chmod(0o755)
        grace_harness_file = grace_dir / "harness.sh"
        grace_harness_file.write_text(
            preamble + f"\nrun_with_timeout 1 {shlex.quote(str(grace_cmd))}\n",
            encoding="utf-8",
        )
        if Path("/proc").is_dir():
            # Run inside a child subreaper so adopted grandchildren are reaped directly
            # with waitpid (immune to host zombie-reaping timing or outer subreapers)
            # and we can assert exact SIGKILL termination.
            grace_subreaper_py = (
                "import contextlib, ctypes, os, signal, subprocess, sys, time\n"
                "from pathlib import Path\n"
                "libc = ctypes.CDLL('libc.so.6')\n"
                "assert libc.prctl(36, 1, 0, 0, 0) == 0\n"
                "for _s in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):\n"
                "    signal.signal(_s, signal.SIG_DFL)\n"
                "grace_dir = Path(sys.argv[1])\n"
                "leader_f = Path(sys.argv[2])\n"
                "gc_f = Path(sys.argv[3])\n"
                "bash_argv = sys.argv[4:]\n"
                "def _is_live(pid: int) -> bool:\n"
                "    try:\n"
                "        st = Path(f'/proc/{pid}/stat').read_text(encoding='utf-8')\n"
                "        return st[st.rfind(')') + 2 :].split()[0] != 'Z'\n"
                "    except OSError:\n"
                "        return False\n"
                "proc = subprocess.Popen(\n"
                "    bash_argv,\n"
                "    stdin=subprocess.DEVNULL,\n"
                "    stdout=subprocess.PIPE,\n"
                "    stderr=subprocess.PIPE,\n"
                "    text=True,\n"
                "    env={'PATH': '/usr/bin:/bin', 'TMPDIR': str(grace_dir)},\n"
                ")\n"
                "gc_pid = None\n"
                "try:\n"
                "    deadline = time.monotonic() + 8.0\n"
                "    while time.monotonic() < deadline and (\n"
                "        not leader_f.exists()\n"
                "        or not gc_f.exists()\n"
                "        or not leader_f.read_text(encoding='utf-8').strip()\n"
                "        or not gc_f.read_text(encoding='utf-8').strip()\n"
                "    ):\n"
                "        time.sleep(0.02)\n"
                "    assert leader_f.exists() and leader_f.read_text().strip(), 'no leader pid'\n"
                "    assert gc_f.exists() and gc_f.read_text().strip(), 'no grandchild pid'\n"
                "    leader_pid = int(leader_f.read_text(encoding='utf-8').strip())\n"
                "    gc_pid = int(gc_f.read_text(encoding='utf-8').strip())\n"
                "    assert leader_pid != gc_pid\n"
                "    leader_dead = False\n"
                "    while time.monotonic() < deadline:\n"
                "        if not _is_live(leader_pid):\n"
                "            leader_dead = True\n"
                "            break\n"
                "        time.sleep(0.02)\n"
                "    assert leader_dead, f'leader {leader_pid} did not exit on watchdog timeout'\n"
                "    assert _is_live(gc_pid), f'grandchild {gc_pid} exited before cancel'\n"
                "    proc.terminate()\n"
                "    _, err = proc.communicate(timeout=5)\n"
                "    assert proc.returncode == 143, f'expected 143, got {proc.returncode}: {err}'\n"
                "    reap_deadline = time.monotonic() + 1.5\n"
                "    reaped_status = None\n"
                "    while time.monotonic() < reap_deadline:\n"
                "        try:\n"
                "            wpid, wst = os.waitpid(gc_pid, os.WNOHANG)\n"
                "        except ChildProcessError:\n"
                "            assert not _is_live(gc_pid), f'gc {gc_pid} still live'\n"
                "            reaped_status = -1\n"
                "            break\n"
                "        if wpid == gc_pid:\n"
                "            reaped_status = wst\n"
                "            break\n"
                "        time.sleep(0.02)\n"
                "    assert reaped_status is not None, f'gc {gc_pid} survived mid-grace cancel'\n"
                "    if reaped_status >= 0:\n"
                "        sig_killed = os.WIFSIGNALED(reaped_status)\n"
                "        term_sig = os.WTERMSIG(reaped_status) if sig_killed else -1\n"
                "        assert sig_killed and term_sig == signal.SIGKILL, (\n"
                "            f'expected SIGKILL for gc {gc_pid}, got status={reaped_status}'\n"
                "        )\n"
                "finally:\n"
                "    if proc.poll() is None:\n"
                "        proc.kill()\n"
                "        proc.wait(timeout=5)\n"
                "    if gc_pid is not None:\n"
                "        with contextlib.suppress(OSError):\n"
                "            os.kill(gc_pid, signal.SIGKILL)\n"
                "        with contextlib.suppress(OSError):\n"
                "            os.waitpid(gc_pid, 0)\n"
            )
            grace_proc = subprocess.run(
                [
                    sys.executable,
                    "-S",
                    "-c",
                    grace_subreaper_py,
                    str(grace_dir),
                    str(leader_pid_file),
                    str(gc_pid_file),
                    *_bash_compat32_argv(str(grace_harness_file)),
                ],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            assert grace_proc.returncode == 0, grace_proc.stderr
            assert list(grace_dir.glob(".simbox-to.*")) == []
        else:
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-S",
                    "-c",
                    sig_exec_py,
                    *_bash_compat32_argv(str(grace_harness_file)),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env={"PATH": "/usr/bin:/bin", "TMPDIR": str(grace_dir)},
            )
            gc_pid: int | None = None
            try:
                deadline = time.monotonic() + 8.0
                while time.monotonic() < deadline and (
                    not leader_pid_file.exists()
                    or not gc_pid_file.exists()
                    or not leader_pid_file.read_text(encoding="utf-8").strip()
                    or not gc_pid_file.read_text(encoding="utf-8").strip()
                ):
                    time.sleep(0.02)
                assert leader_pid_file.exists() and leader_pid_file.read_text().strip()
                assert gc_pid_file.exists() and gc_pid_file.read_text().strip()
                leader_pid = int(leader_pid_file.read_text(encoding="utf-8").strip())
                gc_pid = int(gc_pid_file.read_text(encoding="utf-8").strip())
                assert leader_pid != gc_pid
                leader_dead = False
                while time.monotonic() < deadline:
                    try:
                        os.kill(leader_pid, 0)
                    except ProcessLookupError:
                        leader_dead = True
                        break
                    time.sleep(0.02)
                assert leader_dead, f"leader {leader_pid} did not exit on watchdog timeout"
                os.kill(gc_pid, 0)
                proc.terminate()
                _, err = proc.communicate(timeout=5)
                assert proc.returncode == 143, f"expected 143, got {proc.returncode}: {err}"
                reap_deadline = time.monotonic() + 1.5
                gc_alive = True
                while time.monotonic() < reap_deadline:
                    try:
                        os.kill(gc_pid, 0)
                    except ProcessLookupError:
                        gc_alive = False
                        break
                    time.sleep(0.02)
                assert not gc_alive, f"TERM-ignoring grandchild {gc_pid} survived mid-grace cancel"
                assert list(grace_dir.glob(".simbox-to.*")) == []
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                if gc_pid is not None:
                    with contextlib.suppress(OSError):
                        os.kill(gc_pid, signal.SIGKILL)

    def test_wave4_round2_indented_enumerate_redos_and_expanduser_error_translation(
        self, tmp_path: Path
    ) -> None:
        from simbox.iphone import (
            _AMBIGUITY_DISPLAY_LIST_RE,
            _SCREEN_HEADER_RE,
            _SCREEN_KV_RE,
            parse_simctl_io_displays,
            wrap_guest_timeout,
        )

        # 1. Exact real-world Xcode 27.2 indented `simctl io <duo> enumerate` output
        #    (Connected Screens: and (1) LCD: indented under DisplayAdapter port, followed by Port:)
        live_indented = """Port:
    UUID: 7F77F3E9-3A94-4E09-9DAF-BCCA2F074F84
    Class: DisplayAdapter
    Port Identifier: com.apple.framebuffer.server
    Power state: On
    Creatable Screen Properties:
    Connected Screens:
    (1) LCD:
        Screen ID: 1
        Name: LCD
        Unique ID: 768F4CAA-6A88-4016-9D58-0E175AAFB4BE
        Device Name: primary
        Seed: 1
        Screen Type: Integrated
        Pixel Size: {1398, 2034}
        Preferred UI Scale: 3
        Colorspace: DCI-P3
    (2) TVOut:
        Screen ID: 2
        Name: TVOut
        Device Name: external-0
        Screen Type: TVOut
        Pixel Size: {720, 480}
        Preferred UI Scale: 1
        Colorspace: sRGB
    (3) LCD-1:
        Screen ID: 3
        Name: LCD-1
        Unique ID: E7B67C20-0B27-4507-8572-B4D74D879272
        Device Name: primary-1
        Seed: 3
        Screen Type: Integrated
        Pixel Size: {2007, 2853}
        Preferred UI Scale: 3
        Colorspace: sRGB

Port:
    UUID: EB01D354-A913-4025-A782-4CA730E171CB
    Class: Accelerator
    Port Identifier: com.apple.accelerator.metal
    Power state: On
"""
        parsed_live = parse_simctl_io_displays(live_indented)
        assert len(parsed_live) == 3
        assert parsed_live[0].screen_id == "1"
        assert parsed_live[0].role == "cover"
        assert (parsed_live[0].width, parsed_live[0].height) == (1398, 2034)
        assert parsed_live[1].screen_type == "TVOut"
        assert parsed_live[1].role is None
        assert parsed_live[2].screen_id == "3"
        assert parsed_live[2].role == "inner"
        assert (parsed_live[2].width, parsed_live[2].height) == (2007, 2853)

        # 2. Quadratic ReDoS immunity on 256 KiB space runs without ':'
        spaces_256k = " " * (256 * 1024)
        t0 = time.monotonic()
        assert _SCREEN_HEADER_RE.match("(1)" + spaces_256k) is None
        assert _SCREEN_KV_RE.match(spaces_256k) is None
        assert _AMBIGUITY_DISPLAY_LIST_RE.search("displays:" + spaces_256k) is None
        assert (
            parse_simctl_io_displays(
                "    Connected Screens:\n    (1)" + spaces_256k + "\n    " + spaces_256k + "\n"
            )
            == []
        )
        assert (time.monotonic() - t0) < 0.2

        # 3. RuntimeError from Path.expanduser() on ~nonexistent_user translates
        #    to IphoneBridgeError.
        bridge = IphoneBridge(GuestSshClient(SshConfig(port=2222, user="simbox")))
        bad_user_path = Path("~simbox_nonexistent_user_xyz_999999/shot.png")
        with pytest.raises(IphoneBridgeError, match="Failed to prepare screenshot output"):
            bridge.screenshot("booted", bad_user_path)
        with pytest.raises(IphoneBridgeError, match="Failed to resolve screenshot output"):
            bridge.screenshot_all("booted", bad_user_path)

        # 4. screenshot_all rejects a symlink at the supplied base path without redirecting
        #    derived files into the symlink target's directory.
        archive_dir = tmp_path / "archive_r1"
        archive_dir.mkdir()
        archive_target = archive_dir / "old.png"
        archive_target.write_bytes(b"ARCHIVE")
        shots_dir = tmp_path / "shots_r1"
        shots_dir.mkdir()
        base_link = shots_dir / "duo.png"
        base_link.symlink_to(archive_target)
        with pytest.raises(IphoneBridgeError, match="Refusing symlinked screenshot output path"):
            bridge.screenshot_all("booted", base_link)
        assert not (archive_dir / "old-cover.png").exists()
        assert not (archive_dir / "old-inner.png").exists()

        # 5. screenshot_all rolls back already-replaced destinations when the 2nd os.replace fails
        #    (restoring prior cover file AND unlinking a newly created cover file).
        rb_dir = tmp_path / "rollback_r1"
        rb_dir.mkdir()
        valid_png = _minimal_valid_png()
        prior_cover = rb_dir / "duo-cover.png"
        prior_cover.write_bytes(b"PRIOR-COVER-DATA")
        prior_inner = rb_dir / "duo-inner.png"
        prior_inner.write_bytes(b"PRIOR-INNER-DATA")

        ssh_rb = MagicMock(spec=GuestSshClient)
        ssh_rb.run.return_value = _completed(self.SAMPLE_DUO_ENUMERATE)

        def fake_stream_rb(cmd: str, dest: Path, *, max_bytes: int, timeout: float) -> int:
            dest.write_bytes(valid_png)
            return len(valid_png)

        ssh_rb.run_stdout_to_file.side_effect = fake_stream_rb
        bridge_rb = IphoneBridge(ssh_rb)

        real_replace = os.replace

        def fail_on_inner_replace(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            assert kwargs.get("src_dir_fd") is not None
            assert kwargs.get("dst_dir_fd") is not None
            if Path(dst).name == prior_inner.name and Path(src).name.startswith(".simbox-shot-"):
                raise OSError("simulated EISDIR on second replace")
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]

        with (
            patch("simbox.iphone.os.replace", side_effect=fail_on_inner_replace),
            pytest.raises(IphoneBridgeError, match="Failed to save screenshot to"),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, rb_dir / "duo.png")
        assert prior_cover.read_bytes() == b"PRIOR-COVER-DATA"
        assert prior_inner.read_bytes() == b"PRIOR-INNER-DATA"
        assert list(rb_dir.glob(".simbox-*")) == []

        # When neither destination existed beforehand, 2nd replace failure unlinks the 1st file.
        prior_cover.unlink()
        prior_inner.unlink()
        with (
            patch("simbox.iphone.os.replace", side_effect=fail_on_inner_replace),
            pytest.raises(IphoneBridgeError, match="Failed to save screenshot to"),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, rb_dir / "duo.png")
        assert not prior_cover.exists()
        assert not prior_inner.exists()
        assert list(rb_dir.glob(".simbox-*")) == []

        # 6. wrap_guest_timeout refuses to start the guest command when both TMPDIR and /tmp
        #    mktemp calls fail (exits 125 without running inner command).
        no_mktemp_bin = tmp_path / "no_mktemp_bin"
        no_mktemp_bin.mkdir()
        fake_mktemp = no_mktemp_bin / "mktemp"
        fake_mktemp.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        fake_mktemp.chmod(0o755)
        marker_should_not_exist = tmp_path / "should_not_run.txt"
        wrapped_fail = wrap_guest_timeout(
            f"printf ran > {shlex.quote(str(marker_should_not_exist))}",
            5.0,
        )
        res_mktemp_fail = subprocess.run(
            ["/bin/sh", "-c", wrapped_fail],
            capture_output=True,
            text=True,
            env={
                "PATH": f"{no_mktemp_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "TMPDIR": str(tmp_path / "missing_tmpdir"),
            },
            timeout=10.0,
        )
        assert res_mktemp_fail.returncode == 125
        assert "failed to create guest watchdog marker" in res_mktemp_fail.stderr
        assert not marker_should_not_exist.exists()

        # 7. screenshot_all keeps staging, validation, publication, rollback, and cleanup anchored
        #    to the opened directory fd when the output directory path is swapped for a symlink
        #    mid-run, restoring pre-existing screenshots on verification failure while keeping
        #    the symlink target completely untouched.
        anchor_root = tmp_path / "anchor_r2"
        anchor_root.mkdir()
        shots_orig = anchor_root / "shots"
        shots_orig.mkdir()
        (shots_orig / "duo-cover.png").write_bytes(b"PRE-SWAP-COVER")
        (shots_orig / "duo-inner.png").write_bytes(b"PRE-SWAP-INNER")
        shots_moved = anchor_root / "shots_moved"
        evil_dir = anchor_root / "evil_target"
        evil_dir.mkdir()
        real_ssh = GuestSshClient(
            SshConfig(
                port=2222,
                user="simbox",
                known_hosts_file=tmp_path / "known_hosts_r2",
                multiplex=False,
            )
        )
        py_emit_png = (
            "import base64, sys; "
            f"sys.stdout.buffer.write(base64.b64decode({base64.b64encode(valid_png).decode()!r}))"
        )
        swap_count = 0

        def fake_build_argv(cmd: str, _control_path: Path | None = None) -> list[str]:
            nonlocal swap_count
            swap_count += 1
            if swap_count == 1 and shots_orig.exists() and not shots_orig.is_symlink():
                shots_orig.rename(shots_moved)
                shots_orig.symlink_to(evil_dir)
            return [sys.executable, "-c", py_emit_png]

        bridge_anchor = IphoneBridge(real_ssh)
        with (
            patch.object(real_ssh, "run", return_value=_completed(self.SAMPLE_DUO_ENUMERATE)),
            patch.object(real_ssh, "build_ssh_argv", side_effect=fake_build_argv),
            pytest.raises(IphoneBridgeError, match="moved or was replaced during capture"),
        ):
            bridge_anchor.screenshot_all(SAMPLE_UDID, shots_orig / "duo.png")
        assert (shots_moved / "duo-cover.png").read_bytes() == b"PRE-SWAP-COVER"
        assert (shots_moved / "duo-inner.png").read_bytes() == b"PRE-SWAP-INNER"
        assert list(shots_moved.glob(".simbox-*")) == []
        assert list(evil_dir.iterdir()) == []

        # 8. If a directory appears at duo-inner.png right before os.replace(), it is NOT moved
        #    into a backup; publication fails with EISDIR and duo-cover.png is rolled back.
        dir_race = tmp_path / "dir_race_r2"
        dir_race.mkdir()
        race_cover = dir_race / "duo-cover.png"
        race_cover.write_bytes(b"ORIG-COVER-RACE")
        race_inner = dir_race / "duo-inner.png"

        def inject_dir_before_inner_replace(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            if Path(dst).name == race_inner.name and Path(src).name.startswith(".simbox-shot-"):
                race_inner.mkdir(exist_ok=True)
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]

        with (
            patch("simbox.iphone.os.replace", side_effect=inject_dir_before_inner_replace),
            pytest.raises(IphoneBridgeError, match="Failed to save screenshot to"),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, dir_race / "duo.png")
        assert race_inner.is_dir()
        assert race_cover.read_bytes() == b"ORIG-COVER-RACE"
        assert list(dir_race.glob(".simbox-*")) == []

        # 9. KeyboardInterrupt immediately after os.replace() (before confirmed=True) rolls back
        #    both pre-existing destinations and fresh destinations using inode reconciliation.
        ki_dir = tmp_path / "ki_rollback_r2"
        ki_dir.mkdir()
        ki_cover = ki_dir / "duo-cover.png"
        ki_cover.write_bytes(b"KI-PRIOR-COVER")
        ki_inner = ki_dir / "duo-inner.png"
        ki_inner.write_bytes(b"KI-PRIOR-INNER")

        def interrupt_after_inner_replace(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]
            if Path(dst).name == ki_inner.name and Path(src).name.startswith(".simbox-shot-"):
                raise KeyboardInterrupt("simulated Ctrl-C after kernel rename")

        with (
            patch("simbox.iphone.os.replace", side_effect=interrupt_after_inner_replace),
            pytest.raises(KeyboardInterrupt),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, ki_dir / "duo.png")
        assert ki_cover.read_bytes() == b"KI-PRIOR-COVER"
        assert ki_inner.read_bytes() == b"KI-PRIOR-INNER"
        assert list(ki_dir.glob(".simbox-*")) == []

        # Fresh destinations interrupted right after 2nd kernel rename are both unlinked.
        ki_cover.unlink()
        ki_inner.unlink()
        with (
            patch("simbox.iphone.os.replace", side_effect=interrupt_after_inner_replace),
            pytest.raises(KeyboardInterrupt),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, ki_dir / "duo.png")
        assert not ki_cover.exists()
        assert not ki_inner.exists()
        assert list(ki_dir.glob(".simbox-*")) == []

        # 10. If backup restoration itself fails during rollback, the backup file is preserved
        #     on disk and surfaced in IphoneBridgeError.
        pres_dir = tmp_path / "preserve_bak_r2"
        pres_dir.mkdir()
        pres_cover = pres_dir / "duo-cover.png"
        pres_cover.write_bytes(b"PRESERVE-COVER")
        pres_inner = pres_dir / "duo-inner.png"
        pres_inner.write_bytes(b"PRESERVE-INNER")

        def fail_inner_and_restore(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            src_name = Path(src).name
            dst_name = Path(dst).name
            if dst_name == pres_inner.name and src_name.startswith(".simbox-shot-"):
                raise OSError("simulated second replace failure")
            if dst_name == pres_cover.name and src_name.startswith(".simbox-bak-"):
                raise OSError("simulated restore failure")
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]

        with (
            patch("simbox.iphone.os.replace", side_effect=fail_inner_and_restore),
            pytest.raises(IphoneBridgeError, match="rollback preserved backup\\(s\\) at:"),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, pres_dir / "duo.png")
        preserved_baks = list(pres_dir.glob(".simbox-bak-*"))
        assert len(preserved_baks) == 1
        assert preserved_baks[0].read_bytes() == b"PRESERVE-COVER"
        assert pres_inner.read_bytes() == b"PRESERVE-INNER"

        # 11. _backup_regular_file_in_dir copy fallback (when os.link raises EPERM) restores
        #     original bytes & permissions on rollback, and enforces MAX_PNG_FILE_BYTES cap.
        copy_dir = tmp_path / "copy_fallback_r2"
        copy_dir.mkdir()
        copy_cover = copy_dir / "duo-cover.png"
        copy_cover.write_bytes(b"COPY-FALLBACK-COVER-BYTES")
        copy_cover.chmod(0o640)
        copy_inner = copy_dir / "duo-inner.png"
        copy_inner.write_bytes(b"COPY-FALLBACK-INNER-BYTES")

        def fail_link_eperm(*_args: object, **_kwargs: object) -> None:
            raise PermissionError(errno.EPERM, "hardlinks disallowed")

        with (
            patch("simbox.iphone.os.link", side_effect=fail_link_eperm),
            patch("simbox.iphone.os.replace", side_effect=fail_on_inner_replace),
            pytest.raises(IphoneBridgeError, match="Failed to save screenshot to"),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, copy_dir / "duo.png")
        assert copy_cover.read_bytes() == b"COPY-FALLBACK-COVER-BYTES"
        assert stat.S_IMODE(copy_cover.stat().st_mode) == 0o640
        assert copy_inner.read_bytes() == b"COPY-FALLBACK-INNER-BYTES"
        assert list(copy_dir.glob(".simbox-*")) == []

        with (
            patch("simbox.iphone.os.link", side_effect=fail_link_eperm),
            patch("simbox.iphone.MAX_PNG_FILE_BYTES", 8),
            pytest.raises(IphoneBridgeError, match="exceeds backup size limit"),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, copy_dir / "duo.png")
        assert copy_cover.read_bytes() == b"COPY-FALLBACK-COVER-BYTES"
        assert list(copy_dir.glob(".simbox-*")) == []

        # 12. screenshot() (single display) stays anchored to dir_fd across mid-run directory
        #     swap, rolls back pre-existing output on directory move, and rejects bad targets.
        single_root = tmp_path / "single_anchor_r2"
        single_root.mkdir()
        single_orig = single_root / "shots"
        single_orig.mkdir()
        (single_orig / "one.png").write_bytes(b"PRE-SWAP-ONE")
        single_moved = single_root / "shots_moved"
        single_evil = single_root / "evil"
        single_evil.mkdir()
        real_ssh_single = GuestSshClient(
            SshConfig(
                port=2222,
                user="simbox",
                known_hosts_file=tmp_path / "known_hosts_single_r2",
                multiplex=False,
            )
        )

        def swap_on_single_argv(cmd: str, _control_path: Path | None = None) -> list[str]:
            if single_orig.exists() and not single_orig.is_symlink():
                single_orig.rename(single_moved)
                single_orig.symlink_to(single_evil)
            return [sys.executable, "-c", py_emit_png]

        bridge_single = IphoneBridge(real_ssh_single)
        with (
            patch.object(real_ssh_single, "build_ssh_argv", side_effect=swap_on_single_argv),
            pytest.raises(IphoneBridgeError, match="moved or was replaced during capture"),
        ):
            bridge_single.screenshot(SAMPLE_UDID, single_orig / "one.png")
        assert (single_moved / "one.png").read_bytes() == b"PRE-SWAP-ONE"
        assert list(single_moved.glob(".simbox-*")) == []
        assert list(single_evil.iterdir()) == []

        bad_targets_dir = tmp_path / "single_bad_targets_r2"
        bad_targets_dir.mkdir()
        single_link = bad_targets_dir / "link.png"
        single_link.symlink_to(bad_targets_dir / "missing.png")
        single_dir_target = bad_targets_dir / "dir.png"
        single_dir_target.mkdir()
        single_fifo = bad_targets_dir / "pipe.png"
        os.mkfifo(single_fifo)
        with pytest.raises(IphoneBridgeError, match="Refusing symlinked screenshot output path"):
            bridge_rb.screenshot(SAMPLE_UDID, single_link)
        with pytest.raises(IphoneBridgeError, match="must be a file path, not a directory"):
            bridge_rb.screenshot(SAMPLE_UDID, single_dir_target)
        with pytest.raises(IphoneBridgeError, match="must be a regular file"):
            bridge_rb.screenshot(SAMPLE_UDID, single_fifo)

        # 13. open_dir_anchored traverses execute-only (0o111) ancestors on Linux and
        #     screenshot_all rejects a symlink swapped onto resolved_parent during list_displays().
        from simbox.iphone import open_dir_anchored

        if hasattr(os, "O_PATH"):
            exec_only = tmp_path / "exec_only_r2"
            exec_leaf = exec_only / "leaf"
            exec_leaf.mkdir(parents=True)
            exec_only.chmod(0o111)
            try:
                anchored_fd = open_dir_anchored(exec_leaf, create=False, resolve=False)
                os.close(anchored_fd)
            finally:
                exec_only.chmod(0o755)

        toctou_root = tmp_path / "toctou_r2"
        toctou_root.mkdir()
        toctou_shots = toctou_root / "shots"
        toctou_shots.mkdir()
        toctou_moved = toctou_root / "shots_moved"
        toctou_evil = toctou_root / "evil"
        toctou_evil.mkdir()
        ssh_toctou = MagicMock(spec=GuestSshClient)

        def swap_during_list_displays(*_args: object, **_kwargs: object) -> object:
            if toctou_shots.exists() and not toctou_shots.is_symlink():
                toctou_shots.rename(toctou_moved)
                toctou_shots.symlink_to(toctou_evil)
            return _completed(self.SAMPLE_DUO_ENUMERATE)

        ssh_toctou.run.side_effect = swap_during_list_displays
        bridge_toctou = IphoneBridge(ssh_toctou)
        with pytest.raises(IphoneBridgeError, match="Failed to prepare screenshot output"):
            bridge_toctou.screenshot_all(SAMPLE_UDID, toctou_shots / "duo.png")
        ssh_toctou.run_stdout_to_file.assert_not_called()
        assert list(toctou_evil.iterdir()) == []

        # 14. Fail-closed backup preservation:
        #     (a) A second KeyboardInterrupt mid-rollback leaves earlier backups intact on disk.
        ki2_dir = tmp_path / "ki2_preserve_r2"
        ki2_dir.mkdir()
        ki2_cover = ki2_dir / "duo-cover.png"
        ki2_cover.write_bytes(b"KI2-COVER-DATA")
        ki2_inner = ki2_dir / "duo-inner.png"
        ki2_inner.write_bytes(b"KI2-INNER-DATA")

        def fail_inner_and_interrupt_rollback(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            src_name = Path(src).name
            dst_name = Path(dst).name
            if dst_name == ki2_inner.name and src_name.startswith(".simbox-shot-"):
                raise OSError("simulated 2nd replace fail")
            if dst_name == ki2_cover.name and src_name.startswith(".simbox-bak-"):
                raise KeyboardInterrupt("simulated 2nd Ctrl-C during rollback")
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]

        with (
            patch("simbox.iphone.os.replace", side_effect=fail_inner_and_interrupt_rollback),
            pytest.raises(KeyboardInterrupt),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, ki2_dir / "duo.png")
        ki2_baks = list(ki2_dir.glob(".simbox-bak-*"))
        assert len(ki2_baks) == 1
        assert ki2_baks[0].read_bytes() == b"KI2-COVER-DATA"

        #     (b) Non-ENOENT OSError from os.lstat during unconfirmed rollback preserves backup.
        eio_dir = tmp_path / "eio_lstat_r2"
        eio_dir.mkdir()
        eio_cover = eio_dir / "duo-cover.png"
        eio_cover.write_bytes(b"EIO-COVER")
        eio_inner = eio_dir / "duo-inner.png"
        eio_inner.write_bytes(b"EIO-INNER")
        real_lstat = os.lstat
        inner_replace_failed = False

        def fail_inner_then_mark(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            nonlocal inner_replace_failed
            if Path(dst).name == eio_inner.name and Path(src).name.startswith(".simbox-shot-"):
                inner_replace_failed = True
                raise OSError("simulated 2nd replace error")
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]

        def fail_lstat_on_rollback(
            path: str | os.PathLike[str],
            *,
            dir_fd: int | None = None,
        ) -> os.stat_result:
            if inner_replace_failed and Path(path).name == eio_inner.name:
                raise OSError(errno.EIO, "simulated EIO on rollback lstat")
            if dir_fd is not None:
                return real_lstat(path, dir_fd=dir_fd)
            return real_lstat(path)

        with (
            patch("simbox.iphone.os.replace", side_effect=fail_inner_then_mark),
            patch("simbox.iphone.os.lstat", side_effect=fail_lstat_on_rollback),
            pytest.raises(IphoneBridgeError, match="rollback preserved backup\\(s\\) at:"),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, eio_dir / "duo.png")
        eio_baks = list(eio_dir.glob(".simbox-bak-*"))
        assert len(eio_baks) == 1
        assert eio_baks[0].read_bytes() == b"EIO-INNER"
        assert eio_cover.read_bytes() == b"EIO-COVER"

        # 15. fchmod failure during copy-fallback backup propagates before publication starts,
        #     cleaning up the incomplete backup and leaving destinations untouched.
        fchmod_dir = tmp_path / "fchmod_fail_r3"
        fchmod_dir.mkdir()
        fchmod_cover = fchmod_dir / "duo-cover.png"
        fchmod_cover.write_bytes(b"FCHMOD-COVER")
        fchmod_cover.chmod(0o640)
        with (
            patch("simbox.iphone.os.link", side_effect=fail_link_eperm),
            patch("simbox.iphone.os.fchmod", side_effect=PermissionError(errno.EPERM, "no chmod")),
            pytest.raises(IphoneBridgeError, match="Failed to save screenshot to"),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, fchmod_dir / "duo.png")
        assert fchmod_cover.read_bytes() == b"FCHMOD-COVER"
        assert stat.S_IMODE(fchmod_cover.stat().st_mode) == 0o640
        assert list(fchmod_dir.glob(".simbox-*")) == []

        # 16. A GuestSshClient subclass inheriting native streaming uses run_stdout_to_dir_fd
        #     (never run_stdout_to_file) across multi-display screenshot_all() even after display 1
        #     swaps the output directory to a symlink; non-subclass doubles & input validation also
        #     hold strictly.
        from types import SimpleNamespace

        dir_fd_calls: list[str] = []
        file_calls: list[str] = []

        class _SubclassSsh(GuestSshClient):
            def run_stdout_to_dir_fd(
                self,
                remote_cmd: str,
                dir_fd: int,
                dest_name: str,
                *,
                display_path: Path,
                max_bytes: int,
                timeout: float = 60.0,
            ) -> int:
                dir_fd_calls.append(dest_name)
                return super().run_stdout_to_dir_fd(
                    remote_cmd,
                    dir_fd,
                    dest_name,
                    display_path=display_path,
                    max_bytes=max_bytes,
                    timeout=timeout,
                )

        sub_root = tmp_path / "subclass_anchor_r3"
        sub_root.mkdir()
        sub_orig = sub_root / "shots"
        sub_orig.mkdir()
        sub_moved = sub_root / "shots_moved"
        sub_evil = sub_root / "evil"
        sub_evil.mkdir()
        sub_ssh = _SubclassSsh(
            SshConfig(
                port=2222,
                user="simbox",
                known_hosts_file=tmp_path / "known_hosts_sub_r3",
                multiplex=False,
            )
        )

        # Also test a plain subclass that overrides NEITHER streaming method.
        class _PureSubclassSsh(GuestSshClient):
            pass

        pure_sub = _PureSubclassSsh(
            SshConfig(
                port=2222,
                user="simbox",
                known_hosts_file=tmp_path / "known_hosts_pure_r3",
                multiplex=False,
            )
        )
        pure_orig = sub_root / "pure_shots"
        pure_orig.mkdir()
        pure_moved = sub_root / "pure_moved"
        pure_evil = sub_root / "pure_evil"
        pure_evil.mkdir()

        def swap_on_pure_argv(cmd: str, _control_path: Path | None = None) -> list[str]:
            if pure_orig.exists() and not pure_orig.is_symlink():
                pure_orig.rename(pure_moved)
                pure_orig.symlink_to(pure_evil)
            return [sys.executable, "-c", py_emit_png]

        with (
            patch.object(pure_sub, "run", return_value=_completed(self.SAMPLE_DUO_ENUMERATE)),
            patch.object(pure_sub, "build_ssh_argv", side_effect=swap_on_pure_argv),
            pytest.raises(IphoneBridgeError, match="moved or was replaced during capture"),
        ):
            IphoneBridge(pure_sub).screenshot_all(SAMPLE_UDID, pure_orig / "duo.png")
        assert list(pure_moved.iterdir()) == []
        assert list(pure_evil.iterdir()) == []

        def swap_on_sub_argv(cmd: str, _control_path: Path | None = None) -> list[str]:
            if sub_orig.exists() and not sub_orig.is_symlink():
                sub_orig.rename(sub_moved)
                sub_orig.symlink_to(sub_evil)
            return [sys.executable, "-c", py_emit_png]

        with (
            patch.object(sub_ssh, "run", return_value=_completed(self.SAMPLE_DUO_ENUMERATE)),
            patch.object(sub_ssh, "build_ssh_argv", side_effect=swap_on_sub_argv),
            patch.object(
                _SubclassSsh,
                "run_stdout_to_file",
                side_effect=lambda *a, **kw: file_calls.append("called"),
            ),
            pytest.raises(IphoneBridgeError, match="moved or was replaced during capture"),
        ):
            IphoneBridge(sub_ssh).screenshot_all(SAMPLE_UDID, sub_orig / "duo.png")
        assert len(dir_fd_calls) == 2
        assert file_calls == []
        assert list(sub_moved.iterdir()) == []
        assert list(sub_evil.iterdir()) == []

        # Subclass overriding ONLY run_stdout_to_file() still stays anchored via
        # run_stdout_to_dir_fd() and never calls its pathname run_stdout_to_file override.
        class _OverrideFileOnlySsh(GuestSshClient):
            def run_stdout_to_file(
                self,
                remote_cmd: str,
                dest_path: Path,
                *,
                max_bytes: int,
                timeout: float = 60.0,
            ) -> int:
                raise AssertionError("run_stdout_to_file override must not be called")

        fo_orig = sub_root / "file_only_shots"
        fo_orig.mkdir()
        (fo_orig / "duo-cover.png").write_bytes(b"FO-ORIG-COVER")
        (fo_orig / "duo-inner.png").write_bytes(b"FO-ORIG-INNER")
        fo_moved = sub_root / "file_only_moved"
        fo_evil = sub_root / "file_only_evil"
        fo_evil.mkdir()
        fo_ssh = _OverrideFileOnlySsh(
            SshConfig(
                port=2222,
                user="simbox",
                known_hosts_file=tmp_path / "known_hosts_fo_r4",
                multiplex=False,
            )
        )

        def swap_on_fo_argv(cmd: str, _control_path: Path | None = None) -> list[str]:
            if fo_orig.exists() and not fo_orig.is_symlink():
                fo_orig.rename(fo_moved)
                fo_orig.symlink_to(fo_evil)
            return [sys.executable, "-c", py_emit_png]

        with (
            patch.object(fo_ssh, "run", return_value=_completed(self.SAMPLE_DUO_ENUMERATE)),
            patch.object(fo_ssh, "build_ssh_argv", side_effect=swap_on_fo_argv),
            pytest.raises(IphoneBridgeError, match="moved or was replaced during capture"),
        ):
            IphoneBridge(fo_ssh).screenshot_all(SAMPLE_UDID, fo_orig / "duo.png")
        assert (fo_moved / "duo-cover.png").read_bytes() == b"FO-ORIG-COVER"
        assert (fo_moved / "duo-inner.png").read_bytes() == b"FO-ORIG-INNER"
        assert list(fo_moved.glob(".simbox-*")) == []
        assert list(fo_evil.iterdir()) == []

        # Instance-assigned non-mock run_stdout_to_file override on a subclass still stays
        # anchored via run_stdout_to_dir_fd; a non-mock client lacking run_stdout_to_dir_fd fails.
        inst_orig = sub_root / "inst_shots"
        inst_orig.mkdir()
        (inst_orig / "duo-cover.png").write_bytes(b"INST-ORIG-COVER")
        (inst_orig / "duo-inner.png").write_bytes(b"INST-ORIG-INNER")
        inst_moved = sub_root / "inst_moved"
        inst_evil = sub_root / "inst_evil"
        inst_evil.mkdir()
        inst_ssh = _PureSubclassSsh(
            SshConfig(
                port=2222,
                user="simbox",
                known_hosts_file=tmp_path / "known_hosts_inst_r5",
                multiplex=False,
            )
        )
        inst_ssh.run_stdout_to_file = lambda *_a, **_kw: (_ for _ in ()).throw(  # type: ignore[method-assign]
            AssertionError("instance run_stdout_to_file override must not be called")
        )

        def swap_on_inst_argv(cmd: str, _control_path: Path | None = None) -> list[str]:
            if inst_orig.exists() and not inst_orig.is_symlink():
                inst_orig.rename(inst_moved)
                inst_orig.symlink_to(inst_evil)
            return [sys.executable, "-c", py_emit_png]

        with (
            patch.object(inst_ssh, "run", return_value=_completed(self.SAMPLE_DUO_ENUMERATE)),
            patch.object(inst_ssh, "build_ssh_argv", side_effect=swap_on_inst_argv),
            pytest.raises(IphoneBridgeError, match="moved or was replaced during capture"),
        ):
            IphoneBridge(inst_ssh).screenshot_all(SAMPLE_UDID, inst_orig / "duo.png")
        assert (inst_moved / "duo-cover.png").read_bytes() == b"INST-ORIG-COVER"
        assert (inst_moved / "duo-inner.png").read_bytes() == b"INST-ORIG-INNER"
        assert list(inst_moved.glob(".simbox-*")) == []
        assert list(inst_evil.iterdir()) == []

        no_dir_fd_client = SimpleNamespace(
            run=lambda *_a, **_kw: _completed(""),
            run_stdout_to_file=lambda *_a, **_kw: 0,
        )
        with pytest.raises(IphoneBridgeError, match="run_stdout_to_dir_fd"):
            IphoneBridge(no_dir_fd_client).screenshot(SAMPLE_UDID, sub_root / "no_dirfd.png")  # type: ignore[arg-type]

        # Non-subclass SimpleNamespace test double implementing both prefers run_stdout_to_dir_fd.
        ns_dir = tmp_path / "ns_double_r3"
        ns_dir.mkdir()
        ns_dir_fd_used = False

        def ns_dir_fd(
            cmd: str,
            dir_fd: int,
            dest_name: str,
            *,
            display_path: Path,
            max_bytes: int,
            timeout: float,
        ) -> int:
            nonlocal ns_dir_fd_used
            ns_dir_fd_used = True
            fd = os.open(dest_name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600, dir_fd=dir_fd)
            try:
                os.write(fd, valid_png)
            finally:
                os.close(fd)
            return len(valid_png)

        ns_client = SimpleNamespace(
            run=lambda *_a, **_kw: _completed(""),
            run_stdout_to_dir_fd=ns_dir_fd,
            run_stdout_to_file=lambda *_a, **_kw: (_ for _ in ()).throw(
                AssertionError("should use run_stdout_to_dir_fd")
            ),
        )
        ns_saved = IphoneBridge(ns_client).screenshot(SAMPLE_UDID, ns_dir / "ns.png")  # type: ignore[arg-type]
        assert ns_dir_fd_used is True
        assert ns_saved.read_bytes() == valid_png

        # Public run_stdout_to_dir_fd validates dir_fd and dest_name strictly.
        for bad_fd in (None, True, -1):
            with pytest.raises(SshError, match="dir_fd must be a non-negative integer"):
                sub_ssh.run_stdout_to_dir_fd(
                    "echo hi",
                    bad_fd,  # type: ignore[arg-type]
                    "out.png",
                    display_path=ns_dir / "out.png",
                    max_bytes=1024,
                )
        with pytest.raises(SshError, match="Invalid output filename"):
            sub_ssh.run_stdout_to_dir_fd(
                "echo hi",
                0,
                "bad\x00name.png",
                display_path=ns_dir / "out.png",
                max_bytes=1024,
            )

        # 17. Pre-registered staging cleanup removes validated temp PNG if KeyboardInterrupt
        #     arrives right after _capture_screenshot_to_temp() returns.
        pre_reg_dir = tmp_path / "prereg_stage_r3"
        pre_reg_dir.mkdir()
        orig_capture = bridge_rb._capture_screenshot_to_temp

        def capture_then_interrupt(*args: object, **kwargs: object) -> str:
            orig_capture(*args, **kwargs)  # type: ignore[arg-type]
            raise KeyboardInterrupt("interrupt right after capture returns")

        with (
            patch.object(
                bridge_rb, "_capture_screenshot_to_temp", side_effect=capture_then_interrupt
            ),
            pytest.raises(KeyboardInterrupt),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, pre_reg_dir / "duo.png")
        assert list(pre_reg_dir.glob(".simbox-*")) == []

        # 18. Rollback never overwrites or deletes a newer screenshot published by another writer
        #     after batch A's cover rename succeeded, and preserves batch A's original cover backup.
        newer_dir = tmp_path / "newer_writer_r3"
        newer_dir.mkdir()
        newer_cover = newer_dir / "duo-cover.png"
        newer_cover.write_bytes(b"BATCH-A-ORIG-COVER")
        newer_inner = newer_dir / "duo-inner.png"
        newer_inner.write_bytes(b"BATCH-A-ORIG-INNER")

        def external_replace_then_fail_inner(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            if Path(dst).name == newer_inner.name and Path(src).name.startswith(".simbox-shot-"):
                # Simulate another writer atomically publishing a newer cover screenshot.
                newer_tmp = newer_dir / ".other-writer.tmp"
                newer_tmp.write_bytes(b"NEWER-WRITER-COVER")
                real_replace(newer_tmp, newer_cover)
                raise OSError("simulated batch A inner failure")
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]

        with (
            patch("simbox.iphone.os.replace", side_effect=external_replace_then_fail_inner),
            pytest.raises(IphoneBridgeError, match="rollback preserved backup\\(s\\) at:"),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, newer_dir / "duo.png")
        assert newer_cover.read_bytes() == b"NEWER-WRITER-COVER"
        assert newer_inner.read_bytes() == b"BATCH-A-ORIG-INNER"
        newer_baks = list(newer_dir.glob(".simbox-bak-*"))
        assert len(newer_baks) == 1
        assert newer_baks[0].read_bytes() == b"BATCH-A-ORIG-COVER"

        # Same when batch A's cover was fresh: rollback must NOT unlink the newer writer's file.
        fresh_newer_dir = tmp_path / "fresh_newer_writer_r3"
        fresh_newer_dir.mkdir()
        fresh_newer_cover = fresh_newer_dir / "duo-cover.png"
        fresh_newer_inner = fresh_newer_dir / "duo-inner.png"

        def external_replace_fresh_then_fail(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            if Path(dst).name == fresh_newer_inner.name and Path(src).name.startswith(
                ".simbox-shot-"
            ):
                newer_tmp = fresh_newer_dir / ".other-writer.tmp"
                newer_tmp.write_bytes(b"NEWER-FRESH-COVER")
                real_replace(newer_tmp, fresh_newer_cover)
                raise OSError("simulated batch A inner failure")
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]

        with (
            patch("simbox.iphone.os.replace", side_effect=external_replace_fresh_then_fail),
            pytest.raises(IphoneBridgeError, match="Failed to save screenshot to"),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, fresh_newer_dir / "duo.png")
        assert fresh_newer_cover.read_bytes() == b"NEWER-FRESH-COVER"
        assert list(fresh_newer_dir.glob(".simbox-*")) == []

        # 19. If output is moved away after an interrupted rename (FileNotFoundError on rollback
        #     lstat), rollback preserves the original backup instead of deleting the only copy.
        moved_dir = tmp_path / "moved_away_r3"
        moved_dir.mkdir()
        moved_cover = moved_dir / "duo-cover.png"
        moved_cover.write_bytes(b"MOVED-ORIG-COVER")
        moved_inner = moved_dir / "duo-inner.png"
        moved_inner.write_bytes(b"MOVED-ORIG-INNER")

        def replace_move_away_and_interrupt(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]
            if Path(dst).name == moved_inner.name and Path(src).name.startswith(".simbox-shot-"):
                moved_inner.rename(moved_dir / "taken-by-other.png")
                raise KeyboardInterrupt("interrupt after rename + external move")

        with (
            patch("simbox.iphone.os.replace", side_effect=replace_move_away_and_interrupt),
            pytest.raises(KeyboardInterrupt),
        ):
            bridge_rb.screenshot_all(SAMPLE_UDID, moved_dir / "duo.png")
        assert moved_cover.read_bytes() == b"MOVED-ORIG-COVER"
        assert (moved_dir / "taken-by-other.png").read_bytes() == valid_png
        moved_baks = list(moved_dir.glob(".simbox-bak-*"))
        assert len(moved_baks) == 1
        assert moved_baks[0].read_bytes() == b"MOVED-ORIG-INNER"

        # 20. screenshot_dir_lock locks the directory inode itself (zero lock files created
        #     anywhere on disk, environment-independent across threads & processes) and fails
        #     closed when the shared flock cannot be acquired.
        from simbox.iphone import screenshot_dir_lock

        lock_target = tmp_path / "lock_target_r4"
        lock_target.mkdir()
        lock_target_fd = open_dir_anchored(lock_target, create=False, resolve=False)
        try:
            active_in_lock = 0
            overlap_seen = False
            lock_events: list[str] = []
            entered = threading.Event()

            def _lock_worker(label: str, hold_s: float) -> None:
                nonlocal active_in_lock, overlap_seen
                with screenshot_dir_lock(lock_target_fd):
                    active_in_lock += 1
                    if active_in_lock > 1:
                        overlap_seen = True
                    lock_events.append(f"enter:{label}")
                    if label == "w1":
                        entered.set()
                    time.sleep(hold_s)
                    lock_events.append(f"exit:{label}")
                    active_in_lock -= 1

            t1 = threading.Thread(target=_lock_worker, args=("w1", 0.08))
            t2 = threading.Thread(target=_lock_worker, args=("w2", 0.01))
            t1.start()
            assert entered.wait(timeout=5.0)
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
            assert overlap_seen is False
            assert lock_events == ["enter:w1", "exit:w1", "enter:w2", "exit:w2"]

            # Cross-process contention holds on the same directory inode even with empty env.
            with screenshot_dir_lock(lock_target_fd):
                child_probe = subprocess.run(
                    [
                        sys.executable,
                        "-c",
                        (
                            f"import fcntl, os; "
                            f"fd = os.open({str(lock_target)!r}, os.O_RDONLY | os.O_DIRECTORY); "
                            "fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)"
                        ),
                    ],
                    capture_output=True,
                    text=True,
                    env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
                    timeout=5.0,
                )
                assert child_probe.returncode != 0
                assert "BlockingIOError" in child_probe.stderr
            assert list(lock_target.iterdir()) == []

            # Fail closed when shared flock cannot be acquired (never fall back to process lock).
            with (
                patch(
                    "fcntl.flock",
                    side_effect=OSError(errno.ENOLCK, "no locks available"),
                ),
                pytest.raises(IphoneBridgeError, match="Failed to acquire shared screenshot"),
                screenshot_dir_lock(lock_target_fd),
            ):
                pass
        finally:
            os.close(lock_target_fd)

        # screenshot_dir_lock also works on an O_PATH dir_fd opened via a 0o111 ancestor.
        if hasattr(os, "O_PATH"):
            lock_anc = tmp_path / "lock_exec_anc_r4"
            lock_leaf = lock_anc / "shots"
            lock_leaf.mkdir(parents=True)
            lock_anc.chmod(0o111)
            try:
                leaf_fd = open_dir_anchored(lock_leaf, create=False, resolve=False)
                try:
                    with screenshot_dir_lock(leaf_fd):
                        pass
                finally:
                    os.close(leaf_fd)
            finally:
                lock_anc.chmod(0o755)

        # 21. _verify_published_paths() rejects an output replaced after os.replace() by a
        #     different regular file OR a symlink, and leaves the replacement untouched while
        #     preserving any prior backup.
        verify_dir = tmp_path / "verify_inode_r3"
        verify_dir.mkdir()
        verify_target = verify_dir / "one.png"
        verify_other = verify_dir / "other.png"
        verify_other.write_bytes(b"EXTERNAL-FILE")

        def hijack_after_replace_with_file(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]
            if Path(dst).name == verify_target.name:
                hijack_tmp = verify_dir / ".hijack.tmp"
                hijack_tmp.write_bytes(b"FOREIGN-INODE")
                real_replace(hijack_tmp, verify_target)

        verify_target.write_bytes(b"PRIOR-SINGLE-BACKUP")
        with (
            patch("simbox.iphone.os.replace", side_effect=hijack_after_replace_with_file),
            pytest.raises(IphoneBridgeError, match="rollback preserved backup\\(s\\) at:"),
        ):
            bridge_rb.screenshot(SAMPLE_UDID, verify_target)
        assert verify_target.read_bytes() == b"FOREIGN-INODE"
        verify_baks = list(verify_dir.glob(".simbox-bak-*"))
        assert len(verify_baks) == 1
        assert verify_baks[0].read_bytes() == b"PRIOR-SINGLE-BACKUP"

        def hijack_after_replace_with_symlink(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]
            if Path(dst).name == verify_target.name:
                verify_target.unlink()
                verify_target.symlink_to(verify_other)

        verify_target.unlink()
        with (
            patch("simbox.iphone.os.replace", side_effect=hijack_after_replace_with_symlink),
            pytest.raises(IphoneBridgeError, match="no longer identifies the saved PNG"),
        ):
            bridge_rb.screenshot(SAMPLE_UDID, verify_target)
        assert verify_target.is_symlink()

        # 22. Publication rejects a staged PNG that was replaced after validation, leaving
        #     destinations untouched; and when a directory move coincides with an external
        #     replacement on one display, rollback restores the untouched display while leaving
        #     the external file intact and preserving its backup.
        tamper_dir = tmp_path / "tamper_stage_r4"
        tamper_dir.mkdir()
        tamper_cover = tamper_dir / "duo-cover.png"
        tamper_cover.write_bytes(b"TAMPER-ORIG-COVER")
        tamper_inner = tamper_dir / "duo-inner.png"
        tamper_inner.write_bytes(b"TAMPER-ORIG-INNER")
        stage_files_seen: list[Path] = []

        def stream_and_tamper_first(cmd: str, dest: Path, *, max_bytes: int, timeout: float) -> int:
            dest.write_bytes(valid_png)
            stage_files_seen.append(dest)
            if len(stage_files_seen) == 2:
                # Replace the already-validated cover staging file before commit starts.
                first_staged = stage_files_seen[0]
                evil_tmp = first_staged.parent / ".tamper-swap.tmp"
                evil_tmp.write_bytes(b"NOT-THE-VALIDATED-PNG")
                real_replace(evil_tmp, first_staged)
            return len(valid_png)

        ssh_tamper = MagicMock(spec=GuestSshClient)
        ssh_tamper.run.return_value = _completed(self.SAMPLE_DUO_ENUMERATE)
        ssh_tamper.run_stdout_to_file.side_effect = stream_and_tamper_first
        with pytest.raises(IphoneBridgeError, match="changed after PNG validation"):
            IphoneBridge(ssh_tamper).screenshot_all(SAMPLE_UDID, tamper_dir / "duo.png")
        assert tamper_cover.read_bytes() == b"TAMPER-ORIG-COVER"
        assert tamper_inner.read_bytes() == b"TAMPER-ORIG-INNER"
        assert list(tamper_dir.glob(".simbox-*")) == []

        # Directory move + concurrent external replacement on cover during inner commit:
        # inner is restored to its original, cover keeps the external file + preserved backup.
        combo_root = tmp_path / "move_plus_ext_r4"
        combo_root.mkdir()
        combo_orig = combo_root / "shots"
        combo_orig.mkdir()
        (combo_orig / "duo-cover.png").write_bytes(b"COMBO-ORIG-COVER")
        (combo_orig / "duo-inner.png").write_bytes(b"COMBO-ORIG-INNER")
        combo_moved = combo_root / "shots_moved"
        combo_evil = combo_root / "evil"
        combo_evil.mkdir()
        combo_ssh = GuestSshClient(
            SshConfig(
                port=2222,
                user="simbox",
                known_hosts_file=tmp_path / "known_hosts_combo_r4",
                multiplex=False,
            )
        )

        def swap_combo_argv(cmd: str, _control_path: Path | None = None) -> list[str]:
            if combo_orig.exists() and not combo_orig.is_symlink():
                combo_orig.rename(combo_moved)
                combo_orig.symlink_to(combo_evil)
            return [sys.executable, "-c", py_emit_png]

        def replace_then_ext_overwrite_cover(
            src: str | os.PathLike[str],
            dst: str | os.PathLike[str],
            **kwargs: object,
        ) -> None:
            real_replace(src, dst, **kwargs)  # type: ignore[arg-type]
            if Path(dst).name == "duo-inner.png" and Path(src).name.startswith(".simbox-shot-"):
                ext_tmp = combo_moved / ".ext-writer.tmp"
                ext_tmp.write_bytes(b"COMBO-EXTERNAL-COVER")
                real_replace(ext_tmp, combo_moved / "duo-cover.png")

        real_readlink = os.readlink

        def stub_combo_fd_readlink(path: str | os.PathLike[str]) -> str:
            if os.fspath(path).startswith("/proc/self/fd/"):
                return str(combo_moved)
            return real_readlink(path)

        with (
            patch.object(combo_ssh, "run", return_value=_completed(self.SAMPLE_DUO_ENUMERATE)),
            patch.object(combo_ssh, "build_ssh_argv", side_effect=swap_combo_argv),
            patch("simbox.iphone.os.replace", side_effect=replace_then_ext_overwrite_cover),
            patch("simbox.iphone.os.readlink", side_effect=stub_combo_fd_readlink),
            pytest.raises(
                IphoneBridgeError, match="rollback preserved backup\\(s\\) at:"
            ) as combo_exc_info,
        ):
            IphoneBridge(combo_ssh).screenshot_all(SAMPLE_UDID, combo_orig / "duo.png")
        assert (combo_moved / "duo-inner.png").read_bytes() == b"COMBO-ORIG-INNER"
        assert (combo_moved / "duo-cover.png").read_bytes() == b"COMBO-EXTERNAL-COVER"
        combo_baks = list(combo_moved.glob(".simbox-bak-*"))
        assert len(combo_baks) == 1
        assert combo_baks[0].read_bytes() == b"COMBO-ORIG-COVER"
        # Error reports verified moved path (independent of procfs via stubbed readlink + real
        # inode check), never stale combo_orig path.
        assert str(combo_orig / combo_baks[0].name) not in combo_exc_info.value.message
        assert str(combo_moved / combo_baks[0].name) in combo_exc_info.value.message
        assert list(combo_evil.iterdir()) == []

        # When /proc/self/fd lookup is unavailable for a moved directory, report basename +
        # moved-directory note rather than a stale path.
        from simbox.core.fs import format_preserved_backup_location, resolve_verified_backup_dir
        from simbox.iphone import _rollback_screenshot_commits

        moved_fd = open_dir_anchored(combo_moved, create=False, resolve=False)
        try:
            with patch("simbox.iphone.os.readlink", side_effect=OSError(errno.ENOENT, "no proc")):
                resolved_v = resolve_verified_backup_dir(moved_fd, combo_orig)
            assert resolved_v is None
            msg_fallback = format_preserved_backup_location(resolved_v, combo_orig, ".bak-x.tmp")
            assert ".bak-x.tmp" in msg_fallback
            assert "moved directory formerly at" in msg_fallback
            assert str(combo_orig / ".bak-x.tmp") not in msg_fallback
        finally:
            os.close(moved_fd)

        # If the directory moves mid-rollback between two preserved backups, final error
        # resolution re-verifies dir_fd at error-construction time so BOTH backups report the
        # final moved location (not a cached stale path).
        mid_root = tmp_path / "mid_rollback_move"
        mid_root.mkdir()
        mid_orig = mid_root / "shots"
        mid_orig.mkdir()
        mid_moved = mid_root / "shots_relocated"
        (mid_orig / ".bak-1.tmp").write_bytes(b"BAK-1")
        (mid_orig / ".bak-2.tmp").write_bytes(b"BAK-2")
        mid_fd = open_dir_anchored(mid_orig, create=False, resolve=False)
        try:
            real_lstat = os.lstat
            mid_calls = 0

            def move_between_entries(
                path: str | os.PathLike[str],
                *,
                dir_fd: int | None = None,
            ) -> os.stat_result:
                nonlocal mid_calls
                mid_calls += 1
                if mid_calls == 2 and mid_orig.exists():
                    mid_orig.rename(mid_moved)
                return real_lstat(path, dir_fd=dir_fd)

            def stub_mid_readlink(path: str | os.PathLike[str]) -> str:
                if os.fspath(path).startswith("/proc/self/fd/"):
                    return str(mid_moved)
                return real_readlink(path)

            mid_preserved: set[str] = {".bak-1.tmp", ".bak-2.tmp"}
            mid_commit_log = [
                ("cover.png", mid_orig / "cover.png", ".bak-1.tmp", (1, 1), (1, 2), True),
                ("inner.png", mid_orig / "inner.png", ".bak-2.tmp", (1, 3), (1, 4), True),
            ]
            with (
                patch("simbox.iphone.os.lstat", side_effect=move_between_entries),
                patch("simbox.iphone.os.readlink", side_effect=stub_mid_readlink),
                pytest.raises(IphoneBridgeError) as mid_exc_info,
            ):
                _rollback_screenshot_commits(
                    mid_fd,
                    mid_orig,
                    mid_commit_log,
                    mid_preserved,
                    IphoneBridgeError("publish failed"),
                )
            mid_msg = mid_exc_info.value.message
            assert str(mid_moved / ".bak-1.tmp") in mid_msg
            assert str(mid_moved / ".bak-2.tmp") in mid_msg
            assert str(mid_orig / ".bak-1.tmp") not in mid_msg
            assert str(mid_orig / ".bak-2.tmp") not in mid_msg
            assert mid_preserved == {".bak-1.tmp", ".bak-2.tmp"}
        finally:
            os.close(mid_fd)

        # 23. read_regular_png_bytes_with_identity detects size/mtime/ctime drift during read,
        #     and verify_staged_identity detects same-size in-place tamper even when os.utime
        #     restores mtime_ns (via st_ctime_ns).
        from simbox._png import (
            read_regular_png_bytes_with_identity,
            validate_png_file_with_identity,
        )
        from simbox.iphone import _private_staging_dir, verify_staged_identity

        id_dir = tmp_path / "identity_r4"
        id_dir.mkdir()
        id_png = id_dir / "valid.png"
        id_png.write_bytes(valid_png)
        id_fd = open_dir_anchored(id_dir, create=False, resolve=False)
        try:
            ok_id, _meta_id, sig_id = validate_png_file_with_identity("valid.png", dir_fd=id_fd)
            assert ok_id is True
            assert sig_id is not None and len(sig_id) == 5
            assert verify_staged_identity(id_fd, "valid.png", sig_id) == (sig_id[0], sig_id[1])

            # Inject a stat result differing ONLY in st_ctime_ns (independent of FS tick timing).
            orig_st = os.lstat("valid.png", dir_fd=id_fd)
            ctime_only_st = SimpleNamespace(
                st_mode=orig_st.st_mode,
                st_dev=sig_id[0],
                st_ino=sig_id[1],
                st_size=sig_id[2],
                st_mtime_ns=sig_id[3],
                st_ctime_ns=sig_id[4] + 1,
            )
            with (
                patch("simbox.iphone.os.lstat", return_value=ctime_only_st),
                pytest.raises(IphoneBridgeError, match="changed after PNG validation"),
            ):
                verify_staged_identity(id_fd, "valid.png", sig_id)

            # Simulate file size / ctime drift between fstat_before and fstat_after during read.
            id_png.write_bytes(valid_png)
            real_fstat = os.fstat
            fstat_calls = 0

            def drifting_fstat(fd: int) -> object:
                nonlocal fstat_calls
                st = real_fstat(fd)
                fstat_calls += 1
                if fstat_calls == 2:
                    return SimpleNamespace(
                        st_mode=st.st_mode,
                        st_dev=st.st_dev,
                        st_ino=st.st_ino,
                        st_size=st.st_size + 1,
                        st_mtime_ns=st.st_mtime_ns,
                        st_ctime_ns=st.st_ctime_ns,
                    )
                return st

            with patch("simbox._png.os.fstat", side_effect=drifting_fstat):
                raw_b, err_b, ident_b = read_regular_png_bytes_with_identity(
                    "valid.png", dir_fd=id_fd
                )
            assert raw_b is None and ident_b is None
            assert err_b.get("reason") == "file_changed_during_read"

            fstat_calls = 0

            def drifting_ctime_fstat(fd: int) -> object:
                nonlocal fstat_calls
                st = real_fstat(fd)
                fstat_calls += 1
                if fstat_calls == 2:
                    return SimpleNamespace(
                        st_mode=st.st_mode,
                        st_dev=st.st_dev,
                        st_ino=st.st_ino,
                        st_size=st.st_size,
                        st_mtime_ns=st.st_mtime_ns,
                        st_ctime_ns=st.st_ctime_ns + 5_000_000,
                    )
                return st

            with patch("simbox._png.os.fstat", side_effect=drifting_ctime_fstat):
                raw_c, err_c, ident_c = read_regular_png_bytes_with_identity(
                    "valid.png", dir_fd=id_fd
                )
            assert raw_c is None and ident_c is None
            assert err_c.get("reason") == "file_changed_during_read"
        finally:
            os.close(id_fd)

        # 24. _private_staging_dir rejects wrong mode (restrictive umask / group bits) and foreign
        #     uid without rmdir-ing foreign-owned dirs, and emits no spurious rmdir warning on
        #     failed mkdir (EACCES).
        ro_parent = tmp_path / "ro_stage_parent_r4"
        ro_parent.mkdir()
        ro_fd = open_dir_anchored(ro_parent, create=False, resolve=False)
        try:
            with (
                patch(
                    "simbox.iphone.os.mkdir",
                    side_effect=PermissionError(errno.EACCES, "simulated mkdir EACCES"),
                ),
                patch("simbox.iphone.logger.warning") as mock_warn,
                pytest.raises(
                    IphoneBridgeError, match="Failed to create private screenshot staging"
                ),
                _private_staging_dir(ro_fd, ro_parent),
            ):
                pass
            mock_warn.assert_not_called()
        finally:
            os.close(ro_fd)

        umask_parent = tmp_path / "umask_stage_r4"
        umask_parent.mkdir()
        umask_fd = open_dir_anchored(umask_parent, create=False, resolve=False)
        old_umask = os.umask(0o177)
        try:
            with (
                pytest.raises(IphoneBridgeError, match="Unsafe private staging directory mode"),
                _private_staging_dir(umask_fd, umask_parent),
            ):
                pass
        finally:
            os.umask(old_umask)
            os.close(umask_fd)
        # Owned wrong-mode dir was still cleaned up cleanly.
        assert list(umask_parent.iterdir()) == []

        # Foreign-owned staging dir must be rejected WITHOUT calling os.rmdir() on it.
        foreign_parent = tmp_path / "foreign_stage_r4"
        foreign_parent.mkdir()
        foreign_fd = open_dir_anchored(foreign_parent, create=False, resolve=False)
        real_fstat_ip = os.fstat

        def fake_foreign_fstat(fd: int) -> os.stat_result:
            st = real_fstat_ip(fd)
            seq = list(st)
            seq[stat.ST_UID] = os.geteuid() + 1
            return os.stat_result(seq)

        try:
            with (
                patch("simbox.iphone.os.fstat", side_effect=fake_foreign_fstat),
                patch("simbox.iphone.os.rmdir") as mock_rmdir,
                pytest.raises(IphoneBridgeError, match="Unsafe private staging directory"),
                _private_staging_dir(foreign_fd, foreign_parent),
            ):
                pass
            mock_rmdir.assert_not_called()
        finally:
            os.close(foreign_fd)

    def test_wave5_open_ui_custom_xcode_console_guard_and_timeout_propagation(
        self, tmp_path: Path
    ) -> None:
        ssh = MagicMock(spec=GuestSshClient)
        bridge = IphoneBridge(ssh)
        valid_png = _minimal_valid_png()

        # 1. open_ui finds Simulator.app under custom Xcode $XDP/Applications/Simulator.app
        #    (e.g. /Applications/Xcode-26.6.0.app/Contents/Developer/Applications/Simulator.app),
        #    probing all $XDP-relative candidates before hardcoded /Applications/Xcode.app paths.
        ssh.run.return_value = _completed("Opened Simulator.app\n")
        bridge.open_ui(SAMPLE_UDID, timeout=45.0)
        ui_cmd = ssh.run.call_args.args[0]
        assert ssh.run.call_args.kwargs["timeout"] == pytest.approx(55.0)
        assert ui_cmd.index("$XDP/Applications/Simulator.app") < ui_cmd.index(
            "/Applications/Xcode.app/Contents/Applications/DeviceHub.app"
        )

        # Default open_ui / screenshot preserve _SIMCTL_LIST_TIMEOUT (90s) floor for name lookup.
        devices_json_90 = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                        {
                            "udid": SAMPLE_UDID,
                            "name": "iPhone Duo",
                            "state": "Booted",
                            "isAvailable": True,
                        }
                    ]
                }
            }
        )
        ssh.reset_mock(side_effect=True)
        ssh.run.side_effect = [_completed(devices_json_90), _completed("Opened Simulator.app\n")]
        bridge.open_ui("iPhone Duo")
        assert ssh.run.call_args_list[0].kwargs["timeout"] == pytest.approx(100.0)
        assert ssh.run.call_args_list[1].kwargs["timeout"] == pytest.approx(40.0)

        custom_bin = tmp_path / "custom_xcode_bin"
        custom_bin.mkdir()
        custom_dev = tmp_path / "Xcode-26.6.0.app" / "Contents" / "Developer"
        sim_app = custom_dev / "Applications" / "Simulator.app"
        sim_app.mkdir(parents=True)
        (custom_bin / "xcode-select").write_text(
            f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(str(custom_dev))}\n",
            encoding="utf-8",
        )
        (custom_bin / "xcode-select").chmod(0o755)
        (custom_bin / "open").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (custom_bin / "open").chmod(0o755)
        (custom_bin / "stat").write_text("#!/bin/sh\nprintf 'simbox\\n'\n", encoding="utf-8")
        (custom_bin / "stat").chmod(0o755)
        (custom_bin / "sudo").write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
        (custom_bin / "sudo").chmod(0o755)
        (custom_bin / "launchctl").write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
        (custom_bin / "launchctl").chmod(0o755)
        ok_proc = subprocess.run(
            _bash_compat32_argv("-c", ui_cmd),
            capture_output=True,
            text=True,
            env=_controlled_bash_env(custom_bin),
            timeout=10,
            check=False,
        )
        assert ok_proc.returncode == 0
        assert f"Opened {sim_app}" in ok_proc.stdout

        # 2. When open fails and /dev/console is owned by root, loginwindow, or _mbsetupuser,
        #    open_ui fails clearly without invoking sudo or launchctl.
        for non_gui_owner in ("root", "loginwindow", "_mbsetupuser"):
            login_bin = tmp_path / f"login_window_bin_{non_gui_owner}"
            login_bin.mkdir()
            (login_bin / "xcode-select").write_text(
                f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(str(custom_dev))}\n",
                encoding="utf-8",
            )
            (login_bin / "xcode-select").chmod(0o755)
            (login_bin / "open").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            (login_bin / "open").chmod(0o755)
            (login_bin / "stat").write_text(
                f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(non_gui_owner)}\n",
                encoding="utf-8",
            )
            (login_bin / "stat").chmod(0o755)
            called_marker = tmp_path / f"should_not_run_{non_gui_owner}"
            (login_bin / "sudo").write_text(
                f"#!/bin/sh\ntouch {shlex.quote(str(called_marker))}\nexit 0\n",
                encoding="utf-8",
            )
            (login_bin / "sudo").chmod(0o755)
            (login_bin / "launchctl").write_text(
                f"#!/bin/sh\ntouch {shlex.quote(str(called_marker))}\nexit 0\n",
                encoding="utf-8",
            )
            (login_bin / "launchctl").chmod(0o755)
            login_proc = subprocess.run(
                _bash_compat32_argv("-c", ui_cmd),
                capture_output=True,
                text=True,
                env=_controlled_bash_env(login_bin),
                timeout=10,
                check=False,
            )
            assert login_proc.returncode == 1
            assert (
                f"No logged-in macOS GUI session on /dev/console (owner: {non_gui_owner})"
                in login_proc.stderr
            )
            assert not called_marker.exists()

        # 3. When open fails over SSH but a real GUI user owns /dev/console, sudo -n launchctl
        #    asuser fallback succeeds cleanly.
        sudo_bin = tmp_path / "sudo_asuser_bin"
        sudo_bin.mkdir()
        (sudo_bin / "xcode-select").write_text(
            f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(str(custom_dev))}\n",
            encoding="utf-8",
        )
        (sudo_bin / "xcode-select").chmod(0o755)
        (sudo_bin / "open").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (sudo_bin / "open").chmod(0o755)
        (sudo_bin / "stat").write_text("#!/bin/sh\nprintf 'simbox\\n'\n", encoding="utf-8")
        (sudo_bin / "stat").chmod(0o755)
        sudo_log = tmp_path / "sudo_args.txt"
        (sudo_bin / "sudo").write_text(
            f"#!/bin/sh\nprintf '%s\\n' \"$*\" > {shlex.quote(str(sudo_log))}\nexit 0\n",
            encoding="utf-8",
        )
        (sudo_bin / "sudo").chmod(0o755)
        (sudo_bin / "launchctl").write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
        (sudo_bin / "launchctl").chmod(0o755)
        sudo_proc = subprocess.run(
            _bash_compat32_argv("-c", ui_cmd),
            capture_output=True,
            text=True,
            env=_controlled_bash_env(sudo_bin),
            timeout=10,
            check=False,
        )
        assert sudo_proc.returncode == 0
        assert f"Opened {sim_app}" in sudo_proc.stdout
        assert "launchctl asuser" in sudo_log.read_text(encoding="utf-8")

        # 4. screenshot(display="cover", timeout=180.0) and screenshot_all(timeout=180.0) forward
        #    timeout=180.0 to _resolve_target / list_displays (never stuck at hardcoded 30s).
        devices_json = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                        {
                            "udid": SAMPLE_UDID,
                            "name": "iPhone Duo",
                            "state": "Booted",
                            "isAvailable": True,
                        }
                    ]
                }
            }
        )
        ssh.reset_mock(side_effect=True)
        ssh.run.side_effect = [
            _completed(devices_json),
            _completed(self.SAMPLE_DUO_ENUMERATE),
        ]

        def write_png(cmd: str, dest: Path, *, max_bytes: int, timeout: float) -> int:
            assert timeout == pytest.approx(190.0)
            dest.write_bytes(valid_png)
            return len(valid_png)

        ssh.run_stdout_to_file.side_effect = write_png
        bridge.screenshot("iPhone Duo", tmp_path / "cover_t180.png", display="cover", timeout=180.0)
        assert ssh.run.call_args_list[0].kwargs["timeout"] == pytest.approx(190.0)
        assert ssh.run.call_args_list[1].kwargs["timeout"] == pytest.approx(190.0)

        ssh.reset_mock(side_effect=True)
        ssh.run.side_effect = [
            _completed(devices_json),
            _completed(self.SAMPLE_DUO_ENUMERATE),
        ]
        ssh.run_stdout_to_file.side_effect = write_png
        bridge.screenshot_all("iPhone Duo", tmp_path / "all_t180.png", timeout=180.0)
        assert ssh.run.call_args_list[0].kwargs["timeout"] == pytest.approx(190.0)
        assert ssh.run.call_args_list[1].kwargs["timeout"] == pytest.approx(190.0)

        # 5. set_posture / set_display_power / list_displays / boot forward custom timeout.
        ssh.reset_mock(side_effect=True)
        ssh.run.side_effect = [
            _completed(""),
            _completed(self.SAMPLE_DUO_ENUMERATE),
            _completed(""),
            _completed(""),
        ]
        with patch("simbox.iphone._sleep"):
            bridge.set_posture(SAMPLE_UDID, "folded", timeout=150.0)
        assert ssh.run.call_args_list[0].kwargs["timeout"] == pytest.approx(160.0)
        assert ssh.run.call_args_list[1].kwargs["timeout"] == pytest.approx(160.0)
        assert ssh.run.call_args_list[2].kwargs["timeout"] == pytest.approx(160.0)
        assert ssh.run.call_args_list[3].kwargs["timeout"] == pytest.approx(160.0)

        # Max host SSH timeout must stay below Linux epoll/poll INT32_MAX ms cap
        # across _exec, run_bytes, run_stdout_to_file, and run_stream_stdin.
        from simbox.iphone import MAX_HOST_SSH_TIMEOUT_SECS

        assert MAX_HOST_SSH_TIMEOUT_SECS < 2_147_483.0
        real_ssh = GuestSshClient(SshConfig(port=2222, multiplex=False))
        noop_argv = [sys.executable, "-c", "pass"]
        with patch.object(real_ssh, "build_ssh_argv", return_value=noop_argv):
            assert (
                real_ssh._exec(
                    noop_argv, timeout=MAX_HOST_SSH_TIMEOUT_SECS, action="max"
                ).returncode
                == 0
            )
            assert real_ssh.run_bytes("true", timeout=MAX_HOST_SSH_TIMEOUT_SECS).returncode == 0
            out_file = tmp_path / "max_to_out.bin"
            assert (
                real_ssh.run_stdout_to_file(
                    "true", out_file, max_bytes=1024, timeout=MAX_HOST_SSH_TIMEOUT_SECS
                )
                == 0
            )
            assert (
                real_ssh.run_stream_stdin(
                    "true",
                    lambda fh: fh.write(b""),
                    timeout=MAX_HOST_SSH_TIMEOUT_SECS,
                ).returncode
                == 0
            )

    def test_wave5_install_app_compat32_timeout_and_cleanup(self, tmp_path: Path) -> None:
        ssh = MagicMock(spec=GuestSshClient)
        bridge = IphoneBridge(ssh)

        # 6. install_app accounts for tar elapsed time via SECONDS=0 / _sbx_rem, wraps
        #    xcrun simctl install in wrap_guest_timeout, and cleans up remote_tmp under compat32.
        app_dir = tmp_path / "Demo.app"
        app_dir.mkdir()
        (app_dir / "Info.plist").write_text("<plist/>", encoding="utf-8")
        ssh.reset_mock(side_effect=True)
        ssh.run_stream_stdin.return_value = _completed("")
        bridge.install_app(SAMPLE_UDID, app_dir, timeout=420.0)
        install_cmd = ssh.run_stream_stdin.call_args.args[0]
        assert "SECONDS=0" in install_cmd
        assert "_sbx_rem" in install_cmd
        assert "xcrun simctl install" in install_cmd
        assert "exit 124" in install_cmd
        assert "420" in install_cmd
        assert ssh.run_stream_stdin.call_args.kwargs["timeout"] == pytest.approx(430.0)

        # Execute the real install_app shell script under bash -O compat32 (with a 1s timeout):
        # (a) fast xcrun succeeds and outer EXIT trap cleans up remote_tmp;
        # (b) stalled xcrun triggers exit 124 and outer EXIT trap still cleans up remote_tmp.
        import io
        import re as _re
        import tempfile

        from simbox.iphone import _write_app_bundle_tar_stream

        tar_buf = io.BytesIO()
        _write_app_bundle_tar_stream(app_dir, tar_buf)
        tar_bytes = tar_buf.getvalue()

        ssh.reset_mock(side_effect=True)
        ssh.run_stream_stdin.return_value = _completed("")
        bridge.install_app(SAMPLE_UDID, app_dir, timeout=2.0)
        short_install_cmd = ssh.run_stream_stdin.call_args.args[0]
        tmp_match = _re.search(r"/tmp/simbox-app-[0-9a-f]+", short_install_cmd)
        assert tmp_match is not None
        guest_tmp_dir = Path(tmp_match.group(0))
        with tempfile.TemporaryDirectory(prefix="simbox-inst-", dir="/tmp") as iso_root:
            isolated_guest_tmp = Path(iso_root) / guest_tmp_dir.name
            iso_install_cmd = short_install_cmd.replace(
                str(guest_tmp_dir),
                str(isolated_guest_tmp),
            )
            ok_inst_bin = tmp_path / "inst_ok_bin"
            ok_inst_bin.mkdir()
            (ok_inst_bin / "sudo").write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
            (ok_inst_bin / "sudo").chmod(0o755)
            seen_plist = tmp_path / "seen_plist.txt"
            (ok_inst_bin / "xcrun").write_text(
                "#!/bin/sh\n"
                f'test -f "$4/Info.plist" && cp "$4/Info.plist" {shlex.quote(str(seen_plist))}\n'
                "exit 0\n",
                encoding="utf-8",
            )
            (ok_inst_bin / "xcrun").chmod(0o755)
            ok_inst_proc = subprocess.run(
                _bash_compat32_argv("-c", iso_install_cmd),
                input=tar_bytes,
                capture_output=True,
                env=_controlled_bash_env(ok_inst_bin),
                timeout=10,
                check=False,
            )
            assert ok_inst_proc.returncode == 0
            assert seen_plist.read_text(encoding="utf-8") == "<plist/>"
            assert not isolated_guest_tmp.exists()

            hang_inst_bin = tmp_path / "inst_hang_bin"
            hang_inst_bin.mkdir()
            (hang_inst_bin / "sudo").write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
            (hang_inst_bin / "sudo").chmod(0o755)
            (hang_inst_bin / "xcrun").write_text("#!/bin/sh\nsleep 30\n", encoding="utf-8")
            (hang_inst_bin / "xcrun").chmod(0o755)
            hang_inst_proc = subprocess.run(
                _bash_compat32_argv("-c", iso_install_cmd),
                input=tar_bytes,
                capture_output=True,
                env=_controlled_bash_env(hang_inst_bin),
                timeout=15,
                check=False,
            )
            assert hang_inst_proc.returncode == 124
            assert not isolated_guest_tmp.exists()

            # (c) Corrupt tar input fails fast with tar's exit code (not 124/0),
            #     never invokes xcrun, and still removes isolated_guest_tmp.
            bad_tar_bin = tmp_path / "inst_bad_tar_bin"
            bad_tar_bin.mkdir()
            (bad_tar_bin / "sudo").write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
            (bad_tar_bin / "sudo").chmod(0o755)
            xcrun_called = tmp_path / "xcrun_should_not_run.txt"
            (bad_tar_bin / "xcrun").write_text(
                f"#!/bin/sh\necho called > {shlex.quote(str(xcrun_called))}\nexit 0\n",
                encoding="utf-8",
            )
            (bad_tar_bin / "xcrun").chmod(0o755)
            bad_tar_proc = subprocess.run(
                _bash_compat32_argv("-c", iso_install_cmd),
                input=b"THIS IS NOT A VALID TAR ARCHIVE",
                capture_output=True,
                env=_controlled_bash_env(bad_tar_bin),
                timeout=10,
                check=False,
            )
            assert bad_tar_proc.returncode not in (0, 124)
            assert not xcrun_called.exists()
            assert not isolated_guest_tmp.exists()

    def test_wave5_watchdog_uses_wall_clock_seconds_not_sleep_count(self, tmp_path: Path) -> None:
        # Watchdog loop uses wall-clock SECONDS (not sleep-iteration count), so heavy CPU
        # load stretching `sleep 1` to 3s still triggers a 3s timeout after 1 loop tick
        # (+ at most 1 post-TERM grace `sleep 1`, i.e. 1..2 calls vs 3..4 under counting).
        from simbox.iphone import wrap_guest_timeout

        drift_bin = tmp_path / "drift_bin"
        drift_bin.mkdir()
        (drift_bin / "sudo").write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
        (drift_bin / "sudo").chmod(0o755)
        sleep_count_file = tmp_path / "sleep_ticks.log"
        real_sleep = "/bin/sleep" if Path("/bin/sleep").exists() else "/usr/bin/sleep"
        (drift_bin / "sleep").write_text(
            "#!/bin/sh\n"
            'if [ "$1" = "1" ]; then\n'
            f"  printf 'x\\n' >> {shlex.quote(str(sleep_count_file))}\n"
            f"  exec {shlex.quote(real_sleep)} 3\n"
            "fi\n"
            f'exec {shlex.quote(real_sleep)} "$@"\n',
            encoding="utf-8",
        )
        (drift_bin / "sleep").chmod(0o755)
        drift_cmd = wrap_guest_timeout(f"{shlex.quote(real_sleep)} 30", 3.0)
        drift_proc = subprocess.run(
            _bash_compat32_argv("-c", drift_cmd),
            capture_output=True,
            text=True,
            env=_controlled_bash_env(drift_bin),
            timeout=20,
            check=False,
        )
        assert drift_proc.returncode == 124
        assert "timed out after 3s" in drift_proc.stderr
        sleep_calls = len(sleep_count_file.read_text(encoding="utf-8").splitlines())
        assert 1 <= sleep_calls <= 2

    def test_wave5_invalid_and_overflowing_timeouts_rejected(self, tmp_path: Path) -> None:
        from simbox.iphone import MAX_GUEST_TIMEOUT_SECS

        ssh = MagicMock(spec=GuestSshClient)
        bridge = IphoneBridge(ssh)
        app_dir = tmp_path / "Demo.app"
        app_dir.mkdir()

        # Invalid & overflowing timeouts rejected consistently across all timeout parameters.
        for bad_to in (
            0,
            -5,
            True,
            float("nan"),
            float("inf"),
            MAX_GUEST_TIMEOUT_SECS + 1,
            2_592_000,
            1e10,
            1e308,
            10**5000,
        ):
            with pytest.raises(SshError):
                bridge.list_devices(timeout=bad_to)  # type: ignore[arg-type]
            with pytest.raises(SshError):
                bridge.list_displays(SAMPLE_UDID, timeout=bad_to)  # type: ignore[arg-type]
            with pytest.raises(SshError):
                bridge.set_display_power(SAMPLE_UDID, "1", True, timeout=bad_to)  # type: ignore[arg-type]
            with pytest.raises(SshError):
                bridge.set_posture(SAMPLE_UDID, "folded", timeout=bad_to)  # type: ignore[arg-type]
            with pytest.raises(SshError):
                bridge.boot(SAMPLE_UDID, timeout=bad_to)  # type: ignore[arg-type]
            with pytest.raises(SshError):
                bridge.shutdown(SAMPLE_UDID, timeout=bad_to)  # type: ignore[arg-type]
            with pytest.raises(SshError):
                bridge.install_app(SAMPLE_UDID, app_dir, timeout=bad_to)  # type: ignore[arg-type]
            with pytest.raises(SshError):
                bridge.open_ui(SAMPLE_UDID, timeout=bad_to)  # type: ignore[arg-type]


class TestWave6SixDeviceMatrixOptimizationsAndUnwedge:
    def test_resolve_simulator_device_six_device_matrix_aliases(self) -> None:
        from simbox.iphone import SimulatorDevice, resolve_simulator_device

        devices = [
            SimulatorDevice(
                udid="11111111-1111-1111-1111-111111111111",
                name="iPhone 17",
                state="Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-26-5",
                is_available=True,
            ),
            SimulatorDevice(
                udid="22222222-2222-2222-2222-222222222222",
                name="iPhone 18 Pro",
                state="Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            ),
            SimulatorDevice(
                udid="33333333-3333-3333-3333-333333333333",
                name="iPhone 18 Pro Max",
                state="Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            ),
            SimulatorDevice(
                udid="44444444-4444-4444-4444-444444444444",
                name="iPad Pro 13-inch (M5)",
                state="Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            ),
            SimulatorDevice(
                udid="55555555-5555-5555-5555-555555555555",
                name="iPad Air 13-inch (M4)",
                state="Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            ),
            SimulatorDevice(
                udid="66666666-6666-6666-6666-666666666666",
                name="iPad Pro 11-inch (M5)",
                state="Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            ),
            SimulatorDevice(
                udid="77777777-7777-7777-7777-777777777777",
                name="iPad Air 11-inch (M4)",
                state="Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            ),
            SimulatorDevice(
                udid="88888888-8888-8888-8888-888888888888",
                name="iPhone Duo",
                state="Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2-iPhone19-4",
                is_available=True,
            ),
            SimulatorDevice(
                udid="99999999-9999-9999-9999-999999999999",
                name="iPad Pro 13-inch (M5) (16GB)",
                state="Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            ),
        ]

        assert resolve_simulator_device(devices, "iphone-17").name == "iPhone 17"
        assert resolve_simulator_device(devices, "iphone 18 pro").name == "iPhone 18 Pro"
        assert resolve_simulator_device(devices, "iphone-18-pro-max").name == "iPhone 18 Pro Max"
        assert resolve_simulator_device(devices, "duo").name == "iPhone Duo"
        assert resolve_simulator_device(devices, "iphone-duo").name == "iPhone Duo"
        assert resolve_simulator_device(devices, "ipad 13").name == "iPad Pro 13-inch (M5)"
        assert resolve_simulator_device(devices, "13-inch ipad").name == "iPad Pro 13-inch (M5)"
        assert resolve_simulator_device(devices, "ipad-13").name == "iPad Pro 13-inch (M5)"
        assert resolve_simulator_device(devices, "ipad 11").name == "iPad Pro 11-inch (M5)"
        assert resolve_simulator_device(devices, "11-inch ipad").name == "iPad Pro 11-inch (M5)"
        assert resolve_simulator_device(devices, "ipad-11").name == "iPad Pro 11-inch (M5)"

        # Falls back to iPad Air when Pro is absent.
        air_only = [d for d in devices if "iPad Pro" not in d.name]
        assert resolve_simulator_device(air_only, "ipad-13").name == "iPad Air 13-inch (M4)"
        assert resolve_simulator_device(air_only, "ipad-11").name == "iPad Air 11-inch (M4)"

        # Unknown name gives helpful error.
        with pytest.raises(IphoneBridgeError, match="No available iOS Simulator named"):
            resolve_simulator_device(devices, "iPhone 99 Ultra")

    def test_unwedge_shell_script_reaps_only_wedged_in_scope_launchers_under_compat32(
        self, tmp_path: Path
    ) -> None:
        from simbox.iphone import _build_unwedge_shell_script, parse_unwedge_output

        target_udid = "321C7A4F-A29B-4152-A194-3EE04F3AA3B6"
        other_udid = "D72D96CC-C1D4-4E2B-8F4D-35C1B51525D4"
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        kill_log = tmp_path / "kill.log"
        kill_log.write_text("", encoding="utf-8")

        (bin_dir / "id").write_text("#!/bin/sh\necho 501\n", encoding="utf-8")
        (bin_dir / "id").chmod(0o755)
        (bin_dir / "kill").write_text(
            f'#!/bin/sh\necho "kill $*" >> {shlex.quote(str(kill_log))}\nexit 0\n',
            encoding="utf-8",
        )
        (bin_dir / "kill").chmod(0o755)
        ps_comm_lines = "\n".join(
            [
                "805 1 501 24000 05:00 /Library/Developer/launchd_sim",
                "905 1 501 24000 05:00 /Library/Developer/launchd_sim",
                "1035 805 501 352 05:06 xpcproxy_sim",
                "824 805 501 1184 01:09:24 xpcproxy_sim",
                "1099 805 501 400 00:05 xpcproxy_sim",
                "1100 805 501 8192 05:00 xpcproxy_sim",
                "1101 805 0 352 05:00 xpcproxy_sim",
                "1102 905 501 352 05:00 xpcproxy_sim",
                "1103 1 501 352 05:00 xpcproxy_sim",
            ]
        )
        ps_args_lines = "\n".join(
            [
                (
                    f"805 1 501 /Library/Developer/launchd_sim "
                    f"/Users/simbox/Devices/{target_udid}/data/var/run/launchd_bootstrap.plist"
                ),
                (
                    f"905 1 501 /Library/Developer/launchd_sim "
                    f"/Users/simbox/Devices/{other_udid}/data/var/run/launchd_bootstrap.plist"
                ),
                # Wedged UIKitApplication on target simulator (should be killed in BOTH modes!)
                ("1035 805 501 xpcproxy_sim UIKitApplication:com.apple.Spotlight[f589][rb-legacy]"),
                # Wedged daemon on target simulator (killed ONLY when include_daemons=True)
                "824 805 501 xpcproxy_sim com.apple.parsecd",
                # Fresh UIKitApplication (< 15s old) -> MUST NOT be killed!
                "1099 805 501 xpcproxy_sim UIKitApplication:com.x10x.app",
                # High-RSS process (> 4096 KB) -> MUST NOT be killed!
                "1100 805 501 xpcproxy_sim UIKitApplication:com.apple.Big",
                # Different UID (0) -> MUST NOT be killed!
                "1101 805 0 xpcproxy_sim UIKitApplication:com.apple.Root",
                # Different simulator (ppid 905) -> MUST NOT be killed when scoped to target_udid!
                "1102 905 501 xpcproxy_sim UIKitApplication:com.apple.OtherSim",
                # Non-launchd_sim parent (ppid 1) -> MUST NOT be killed!
                "1103 1 501 xpcproxy_sim UIKitApplication:com.apple.Orphan",
            ]
        )
        (bin_dir / "ps").write_text(
            "#!/bin/sh\n"
            'case "$*" in\n'
            f"  *comm=*) cat <<'EOF'\n{ps_comm_lines}\nEOF\n  ;;\n"
            f"  *args=*) cat <<'EOF'\n{ps_args_lines}\nEOF\n  ;;\n"
            "  *) exit 2 ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        (bin_dir / "ps").chmod(0o755)
        env = _controlled_bash_env(bin_dir)

        # Note: bash built-in `kill` takes precedence unless overridden or invoked as env;
        # wrap script with a shell function logging kill invocations for deterministic verification.
        log_fn = f'kill() {{ echo "kill $*" >> {shlex.quote(str(kill_log))}; return 0; }}; '

        # Mode 1: UIKitApplication only, scoped to target_udid
        script_uikit = log_fn + _build_unwedge_shell_script(
            min_age_seconds=15,
            max_rss_kb=4096,
            include_daemons=False,
            udid=target_udid,
        )
        proc1 = subprocess.run(
            _bash_compat32_argv("-c", script_uikit),
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=False,
        )
        assert proc1.returncode == 0, proc1.stderr
        res1 = parse_unwedge_output(proc1.stdout, target_udid)
        assert res1.killed_pids == (1035,)
        assert res1.killed_labels == ("UIKitApplication:com.apple.Spotlight[f589][rb-legacy]",)
        assert res1.scanned == 4
        kills1 = kill_log.read_text(encoding="utf-8").splitlines()
        assert kills1 == ["kill -KILL 1035", "kill -CONT 1035"]

        # Mode 2: include_daemons=True, scoped to target_udid -> kills 1035 AND 824 (not 1102)
        kill_log.write_text("", encoding="utf-8")
        script_all = log_fn + _build_unwedge_shell_script(
            min_age_seconds=15,
            max_rss_kb=4096,
            include_daemons=True,
            udid=target_udid,
        )
        proc2 = subprocess.run(
            _bash_compat32_argv("-c", script_all),
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=False,
        )
        assert proc2.returncode == 0, proc2.stderr
        res2 = parse_unwedge_output(proc2.stdout, target_udid)
        assert res2.killed_pids == (1035, 824)
        kills2 = kill_log.read_text(encoding="utf-8").splitlines()
        assert kills2 == [
            "kill -KILL 1035",
            "kill -CONT 1035",
            "kill -KILL 824",
            "kill -CONT 824",
        ]

        # Mode 3: Unknown UDID when launchd_sim exposes UDIDs -> fails closed (kills 0!)
        kill_log.write_text("", encoding="utf-8")
        missing_udid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
        script_missing = log_fn + _build_unwedge_shell_script(
            min_age_seconds=15,
            max_rss_kb=4096,
            include_daemons=True,
            udid=missing_udid,
        )
        proc3 = subprocess.run(
            _bash_compat32_argv("-c", script_missing),
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=False,
        )
        assert proc3.returncode == 0, proc3.stderr
        res3 = parse_unwedge_output(proc3.stdout, missing_udid)
        assert res3.killed_pids == ()
        assert res3.scanned == 0
        assert kill_log.read_text(encoding="utf-8") == ""

    def test_launch_app_and_open_url_auto_unwedge_retry_on_timeout(self) -> None:
        ssh = MagicMock(spec=GuestSshClient)
        bridge = IphoneBridge(ssh)

        # 1. Timeout on launch_app -> unwedge finds wedged PID -> retries once and succeeds!
        ssh.run.side_effect = [
            SshError("SSH command failed (exit 124): simbox: guest command timed out after 60s"),
            _completed("KILLED\t1035\tUIKitApplication:com.apple.Spotlight\nSCANNED\t3\n"),
            _completed("com.x10x.app: 5555\n"),
        ]
        out = bridge.launch_app(SAMPLE_UDID, "com.x10x.app")
        assert out == "com.x10x.app: 5555"
        assert ssh.run.call_count == 3
        assert "xpcproxy_sim" in ssh.run.call_args_list[0].args[0]
        assert "xpcproxy_sim" in ssh.run.call_args_list[1].args[0]

        # 2. Timeout when nothing was wedged -> does NOT waste a retry; raises original error.
        ssh.reset_mock(side_effect=True)
        ssh.run.side_effect = [
            SshError("SSH command failed (exit 124): simbox: guest command timed out after 60s"),
            _completed("SCANNED\t0\n"),
        ]
        with pytest.raises(SshError, match="exit 124"):
            bridge.open_url(SAMPLE_UDID, "https://example.com")
        assert ssh.run.call_count == 2

        # 3. auto_unwedge=False skips pre-launch unwedge AND skips retry.
        ssh.reset_mock(side_effect=True)
        ssh.run.side_effect = [
            SshError("SSH command failed (exit 124): timed out"),
        ]
        with pytest.raises(SshError, match="exit 124"):
            bridge.launch_app(SAMPLE_UDID, "com.x10x.app", auto_unwedge=False)
        assert ssh.run.call_count == 1
        assert "xpcproxy_sim" not in ssh.run.call_args_list[0].args[0]

        # Validation rejects bool for auto_unwedge / min_age / max_rss / include_daemons.
        with pytest.raises(IphoneBridgeError, match="auto_unwedge"):
            bridge.launch_app(SAMPLE_UDID, "com.x10x.app", auto_unwedge="yes")  # type: ignore[arg-type]
        with pytest.raises(IphoneBridgeError, match="min_age_seconds"):
            bridge.unwedge_launchers(SAMPLE_UDID, min_age_seconds=True)  # type: ignore[arg-type]
        with pytest.raises(IphoneBridgeError, match="max_rss_kb"):
            bridge.unwedge_launchers(SAMPLE_UDID, max_rss_kb=0)

    def test_set_posture_wait_booted_flag_settle_validation_and_timeout_no_clamp(self) -> None:
        ssh = MagicMock(spec=GuestSshClient)
        bridge = IphoneBridge(ssh)
        duo_enum = TestWave4IphoneDuoTimeoutAndDebloatHardening.SAMPLE_DUO_ENUMERATE

        # wait_booted=True respects caller timeout=25.0 (no upward clamping to 120s).
        ssh.run.side_effect = [_completed(""), _completed(duo_enum), _completed(""), _completed("")]
        with patch("simbox.iphone._sleep") as mock_sleep:
            bridge.set_posture(SAMPLE_UDID, "folded", timeout=25.0, settle_seconds=0.5)
        assert ssh.run.call_args_list[0].kwargs["timeout"] == pytest.approx(35.0)
        assert f"bootstatus {SAMPLE_UDID} -b" in ssh.run.call_args_list[0].args[0]
        mock_sleep.assert_called_once_with(0.5)

        # wait_booted=False skips bootstatus entirely.
        ssh.reset_mock(side_effect=True)
        ssh.run.side_effect = [_completed(duo_enum), _completed(""), _completed("")]
        with patch("simbox.iphone._sleep") as mock_sleep:
            bridge.set_posture(SAMPLE_UDID, "folded", wait_booted=False, settle_seconds=0.0)
        assert ssh.run.call_count == 3
        mock_sleep.assert_not_called()

        for bad_settle in (True, -1.0, 31.0, float("nan"), float("inf"), 10**400):
            with pytest.raises(IphoneBridgeError, match="settle_seconds"):
                bridge.set_posture(SAMPLE_UDID, "folded", settle_seconds=bad_settle)  # type: ignore[arg-type]
        with pytest.raises(IphoneBridgeError, match="wait_booted"):
            bridge.set_posture(SAMPLE_UDID, "folded", wait_booted="yes")  # type: ignore[arg-type]

    def test_wait_ready_fails_fast_on_repeated_permission_denied(self, tmp_path: Path) -> None:
        client = GuestSshClient(SshConfig(port=2222, known_hosts_file=tmp_path / "known_hosts"))
        with (
            patch.object(
                client,
                "run",
                side_effect=SshError(
                    "SSH command failed (exit 255): "
                    "simbox@127.0.0.1: Permission denied (publickey)."
                ),
            ) as mock_run,
            pytest.raises(SshError, match="rejected authentication"),
        ):
            client.wait_ready(timeout_seconds=120.0, poll_interval=0.0)
        assert mock_run.call_count == 3

        # Non-auth errors keep retrying and reset auth counter.
        with patch.object(
            client,
            "run",
            side_effect=[
                SshError("Permission denied (publickey)"),
                SshError("Connection refused"),
                SshError("Permission denied (publickey)"),
                _completed(""),
            ],
        ) as mock_run2:
            assert client.wait_ready(timeout_seconds=10.0, poll_interval=0.0) is True
        assert mock_run2.call_count == 4

    def test_reverse_tunnel_argv_dual_stack_and_validation(self, tmp_path: Path) -> None:
        from simbox.iphone import parse_tunnel_port_spec

        assert parse_tunnel_port_spec("8081") == (8081, 8081)
        assert parse_tunnel_port_spec("8000:8001") == (8000, 8001)
        for bad in ("", "-R", "0", "70000", "8081:bad", "8081:8082:8083", "8081\n"):
            with pytest.raises(SshError):
                parse_tunnel_port_spec(bad)

        client = GuestSshClient(
            SshConfig(
                port=2222,
                identity_file=tmp_path / "id_ed25519",
                known_hosts_file=tmp_path / "known_hosts",
            )
        )
        argv = client.build_reverse_tunnel_argv(["8081", "8000"])
        assert "-N" in argv
        assert "ExitOnForwardFailure=yes" in argv
        assert "127.0.0.1:8081:127.0.0.1:8081" in argv
        assert "[::1]:8081:127.0.0.1:8081" in argv
        assert "127.0.0.1:8000:127.0.0.1:8000" in argv
        assert "[::1]:8000:127.0.0.1:8000" in argv
        # Must not enable ControlMaster on a dedicated -N tunnel process.
        assert not any(tok.startswith("ControlMaster=") for tok in argv)

        argv_v4 = client.build_reverse_tunnel_argv(["8081"], dual_stack=False)
        assert "127.0.0.1:8081:127.0.0.1:8081" in argv_v4
        assert "[::1]:8081:127.0.0.1:8081" not in argv_v4

        with pytest.raises(SshError, match="Duplicate guest"):
            client.build_reverse_tunnel_argv(["8081:8081", "9000:8081"])

    def test_debloat_script_user_domain_gui_fallback_direct_simctl_and_reboot_note(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        with importlib.resources.as_file(resource) as script_path:
            script_text = script_path.read_text(encoding="utf-8")

        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        call_log = tmp_path / "calls.log"
        call_log.write_text("", encoding="utf-8")

        # launchctl fails on user/ domain to verify automatic gui/ fallback.
        (bin_dir / "launchctl").write_text(
            f'#!/bin/sh\necho "launchctl $*" >> {shlex.quote(str(call_log))}\n'
            'case "$2" in user/*) exit 125 ;; esac\nexit 0\n',
            encoding="utf-8",
        )
        (bin_dir / "launchctl").chmod(0o755)
        (bin_dir / "sudo").write_text(
            '#!/bin/sh\nif [ "$1" = "-n" ]; then shift; fi\n'
            'if [ "$1" = "true" ]; then exit 0; fi\nexec "$@"\n',
            encoding="utf-8",
        )
        (bin_dir / "sudo").chmod(0o755)
        (bin_dir / "system_profiler").write_text(
            "#!/bin/sh\nprintf 'Audio:\\n\\n    Devices:\\n'\nexit 0\n",
            encoding="utf-8",
        )
        (bin_dir / "system_profiler").chmod(0o755)
        # Stub pgrep -x to report audiomxd still running (SIP) -> triggers reboot note!
        (bin_dir / "pgrep").write_text(
            '#!/bin/sh\nif [ "$1" = "-x" ] && [ "$2" = "audiomxd" ]; then\n'
            "  echo 378\n  exit 0\nfi\nexit 1\n",
            encoding="utf-8",
        )
        (bin_dir / "pgrep").chmod(0o755)
        for tool in ("mdutil", "defaults", "pmset"):
            p = bin_dir / tool
            p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            p.chmod(0o755)
        (bin_dir / "sysctl").write_text("#!/bin/sh\necho 4\n", encoding="utf-8")
        (bin_dir / "sysctl").chmod(0o755)

        direct_simctl = tmp_path / "direct-simctl"
        direct_simctl.write_text(
            f'#!/bin/sh\necho "direct-simctl $*" >> {shlex.quote(str(call_log))}\n'
            'if [ "$1" = "list" ]; then\n'
            '  printf "== Devices ==\\n-- iOS 27.2 --\\n'
            '    iPhone 18 Pro (321C7A4F-A29B-4152-A194-3EE04F3AA3B6) (Booted)\\n"\n'
            "fi\nexit 0\n",
            encoding="utf-8",
        )
        direct_simctl.chmod(0o755)

        env = _controlled_bash_env(bin_dir)
        env.pop("SIMBOX_DISABLE_DIRECT_SIMCTL", None)
        env["SIMBOX_SIMCTL_BIN"] = str(direct_simctl)
        env["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "etc_ssh")
        env["SIMBOX_GUEST_STATE_DIR"] = str(tmp_path / "state")

        proc = subprocess.run(
            _bash_compat32_argv("-s", "--"),
            input=script_text,
            capture_output=True,
            text=True,
            env=env,
            timeout=20,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        calls = call_log.read_text(encoding="utf-8")
        sim_u = "321C7A4F-A29B-4152-A194-3EE04F3AA3B6"
        assert "direct-simctl list devices booted" in calls
        assert (
            f"direct-simctl spawn {sim_u} launchctl disable user/foreground/com.apple.corespeechd"
        ) in calls
        assert (
            f"direct-simctl spawn {sim_u} launchctl disable "
            "user/foreground/com.apple.intelligenceplatformd"
        ) in calls
        assert "launchctl disable gui/" in calls
        assert "Reboot note: still-running disabled system daemon(s) under SIP" in proc.stdout
        assert "  ! com.apple.audiomxd" in proc.stdout

    def test_unwedge_script_handles_spaced_runtime_path_spoofs_malformed_ps_and_failed_kill(
        self, tmp_path: Path
    ) -> None:
        from simbox.iphone import _build_unwedge_shell_script, parse_unwedge_output

        target_udid = "321C7A4F-A29B-4152-A194-3EE04F3AA3B6"
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        kill_log = tmp_path / "kill.log"
        kill_log.write_text("", encoding="utf-8")

        (bin_dir / "id").write_text("#!/bin/sh\necho 501\n", encoding="utf-8")
        (bin_dir / "id").chmod(0o755)
        ps_comm_lines = "\n".join(
            [
                # Real macOS launchd_sim path WITH spaces AND a hyphen token in Xcode path
                (
                    "805 1 501 24000 05:00 "
                    "/Applications/Xcode - Beta.app/Contents/Developer/Platforms/"
                    "iPhoneOS.platform/Library/Developer/CoreSimulator/Profiles/Runtimes/"
                    "iOS 27.2.simruntime/Contents/Resources/RuntimeRoot/sbin/launchd_sim"
                ),
                # Spoofed non-launchd_sim process mentioning launchd_sim in an argument
                "850 1 501 24000 05:00 /usr/bin/python3",
                # Spoofed process with flag before launchd_sim
                "851 1 501 12000 05:00 /usr/bin/grep",
                # Real wedged child of 805 -> MUST be killed
                (
                    "1035 805 501 352 05:06 "
                    "/Applications/Xcode - Beta.app/Contents/Developer/Platforms/"
                    "iPhoneOS.platform/Library/Developer/CoreSimulator/Profiles/Runtimes/"
                    "iOS 27.2.simruntime/Contents/Resources/RuntimeRoot/usr/libexec/xpcproxy_sim"
                ),
                # Real wedged child of 805 where kill fails (simulates already-exited PID)
                "1036 805 501 352 05:06 xpcproxy_sim",
                # Spoofed child of real launchd_sim whose comm is /bin/sh (NOT xpcproxy_sim)
                "1039 805 501 352 05:06 /bin/sh",
                # Child of spoofed parent 850 -> MUST NOT be killed
                "1040 850 501 352 05:06 xpcproxy_sim",
                # Malformed ps rows (pid=0, rss=-, malformed etime) -> MUST NOT be killed
                "0 805 501 352 05:06 xpcproxy_sim",
                "1041 805 501 - 05:06 xpcproxy_sim",
                "1042 805 501 352 bad-time xpcproxy_sim",
                "1043 805 501 352 1-2-3 xpcproxy_sim",
            ]
        )
        ps_args_lines = "\n".join(
            [
                (
                    "805 1 501 "
                    "/Applications/Xcode - Beta.app/Contents/Developer/Platforms/"
                    "iPhoneOS.platform/Library/Developer/CoreSimulator/Profiles/Runtimes/"
                    "iOS 27.2.simruntime/Contents/Resources/RuntimeRoot/sbin/launchd_sim "
                    f"/Users/simbox/Devices/{target_udid}/data/var/run/launchd_bootstrap.plist"
                ),
                (
                    "850 1 501 /usr/bin/python3 helper.py "
                    "iOS 27.2.simruntime/Contents/Resources/RuntimeRoot/sbin/launchd_sim "
                    f"{target_udid}"
                ),
                "851 1 501 /usr/bin/grep -F /sbin/launchd_sim /tmp/log",
                "1035 805 501 xpcproxy_sim UIKitApplication:com.apple.Spotlight",
                "1036 805 501 xpcproxy_sim UIKitApplication:com.apple.Gone",
                "1039 805 501 /bin/sh foo.app/xpcproxy_sim UIKitApplication:com.apple.Spoofed",
                "1040 850 501 xpcproxy_sim UIKitApplication:com.apple.SpoofedParent",
                "0 805 501 xpcproxy_sim UIKitApplication:com.apple.ZeroPid",
                "1041 805 501 xpcproxy_sim UIKitApplication:com.apple.DashRss",
                "1042 805 501 xpcproxy_sim UIKitApplication:com.apple.BadTime",
                "1043 805 501 xpcproxy_sim UIKitApplication:com.apple.BadDash",
            ]
        )
        (bin_dir / "ps").write_text(
            "#!/bin/sh\n"
            'case "$*" in\n'
            f"  *comm=*) cat <<'EOF'\n{ps_comm_lines}\nEOF\n  ;;\n"
            f"  *args=*) cat <<'EOF'\n{ps_args_lines}\nEOF\n  ;;\n"
            "  *) exit 2 ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        (bin_dir / "ps").chmod(0o755)
        env = _controlled_bash_env(bin_dir)

        # Simulate kill failing on PID 1036 (e.g. ESRCH) while succeeding on 1035.
        log_fn = (
            'kill() { echo "kill $*" >> '
            f"{shlex.quote(str(kill_log))}; "
            'if [ "$2" = "1036" ]; then return 1; fi; return 0; }; '
        )
        script = log_fn + _build_unwedge_shell_script(
            min_age_seconds=15,
            max_rss_kb=4096,
            include_daemons=False,
            udid=target_udid,
        )
        proc = subprocess.run(
            _bash_compat32_argv("-c", script),
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        res = parse_unwedge_output(proc.stdout, target_udid)
        # Only 1035 succeeded; 1036 failed kill so must NOT be reported in killed_pids.
        assert res.killed_pids == (1035,)
        assert res.killed_labels == ("UIKitApplication:com.apple.Spotlight",)
        kills = kill_log.read_text(encoding="utf-8").splitlines()
        assert "kill -KILL 1035" in kills
        assert "kill -CONT 1035" in kills
        assert not any("1039" in line for line in kills)
        assert not any("1040" in line for line in kills)
        assert not any(" 0" in line for line in kills)
        assert not any("1041" in line for line in kills)
        assert not any("1042" in line for line in kills)
        assert not any("1043" in line for line in kills)

        # Failing ps (either comm= or args=) must fail closed with non-zero exit code.
        (bin_dir / "ps").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (bin_dir / "ps").chmod(0o755)
        proc_fail = subprocess.run(
            _bash_compat32_argv("-c", _build_unwedge_shell_script(udid=target_udid)),
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=False,
        )
        assert proc_fail.returncode != 0

        (bin_dir / "ps").write_text(
            '#!/bin/sh\ncase "$*" in *args=*) exit 1 ;; *) echo "" ;; esac\n',
            encoding="utf-8",
        )
        (bin_dir / "ps").chmod(0o755)
        proc_fail_args = subprocess.run(
            _bash_compat32_argv("-c", _build_unwedge_shell_script(udid=target_udid)),
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=False,
        )
        assert proc_fail_args.returncode != 0

    def test_debloat_user_and_gui_sigterm_and_direct_simctl_dir_isolation(
        self, tmp_path: Path
    ) -> None:
        resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
        with importlib.resources.as_file(resource) as script_path:
            script_text = script_path.read_text(encoding="utf-8")

        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        call_log = tmp_path / "calls.log"
        call_log.write_text("", encoding="utf-8")

        (bin_dir / "launchctl").write_text(
            f'#!/bin/sh\necho "launchctl $*" >> {shlex.quote(str(call_log))}\nexit 0\n',
            encoding="utf-8",
        )
        (bin_dir / "launchctl").chmod(0o755)
        (bin_dir / "xcrun").write_text(
            f'#!/bin/sh\necho "xcrun $*" >> {shlex.quote(str(call_log))}\nexit 0\n',
            encoding="utf-8",
        )
        (bin_dir / "xcrun").chmod(0o755)
        (bin_dir / "sudo").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (bin_dir / "sudo").chmod(0o755)
        (bin_dir / "sysctl").write_text("#!/bin/sh\necho 4\n", encoding="utf-8")
        (bin_dir / "sysctl").chmod(0o755)
        for tool in ("mdutil", "defaults", "pmset"):
            p = bin_dir / tool
            p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            p.chmod(0o755)

        # Point SIMBOX_SIMCTL_BIN to a directory (executable bit set) -> must be rejected
        # and fall back to xcrun simctl!
        fake_dir = tmp_path / "not-a-file-simctl"
        fake_dir.mkdir()
        env = _controlled_bash_env(bin_dir)
        env["SIMBOX_SIMCTL_BIN"] = str(fake_dir)
        env["SIMBOX_SSHD_ETC_DIR"] = str(tmp_path / "etc_ssh")
        env["SIMBOX_GUEST_STATE_DIR"] = str(tmp_path / "state")

        proc = subprocess.run(
            _bash_compat32_argv("-s", "--"),
            input=script_text,
            capture_output=True,
            text=True,
            env=env,
            timeout=20,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        calls = call_log.read_text(encoding="utf-8")
        assert "xcrun simctl list devices booted" in calls
        # When user/ disable succeeds, SIGTERM is sent to BOTH user/ and gui/ domains.
        assert "launchctl kill SIGTERM user/" in calls
        assert "launchctl kill SIGTERM gui/" in calls

    def test_wave6_round1_validation_and_timeout_classifier_edge_cases(
        self, tmp_path: Path
    ) -> None:
        from simbox.iphone import (
            SimulatorDevice,
            _is_guest_timeout_error,
            resolve_simulator_device,
        )

        # 1. resolve_simulator_device honors prefer_booted=False on iPad alias & rejects non-str
        devices = [
            SimulatorDevice(
                udid="11111111-1111-1111-1111-111111111111",
                name="iPad Pro 13-inch (M5)",
                state="Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            ),
            SimulatorDevice(
                udid="22222222-2222-2222-2222-222222222222",
                name="iPad Pro 13-inch (M5) (16GB)",
                state="Booted",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            ),
        ]
        assert (
            resolve_simulator_device(devices, "ipad-13", prefer_booted=True).name
            == "iPad Pro 13-inch (M5) (16GB)"
        )
        assert (
            resolve_simulator_device(devices, "ipad-13", prefer_booted=False).name
            == "iPad Pro 13-inch (M5)"
        )
        with pytest.raises(IphoneBridgeError, match="non-empty UDID"):
            resolve_simulator_device(devices, 123)  # type: ignore[arg-type]

        # 2. _is_guest_timeout_error matches ONLY anchored exit-124 / guest timeout errors
        assert _is_guest_timeout_error("SSH command failed (exit 124): timed out")
        assert _is_guest_timeout_error("SSH command failed (exit 124)")
        assert _is_guest_timeout_error("simbox: guest command timed out after 60s")
        assert not _is_guest_timeout_error("SSH command timed out after 70s")
        assert not _is_guest_timeout_error("SSH streaming command timed out after 70s")
        assert not _is_guest_timeout_error("SSH command failed (exit 255): connection timed out")
        assert not _is_guest_timeout_error("SSH command failed (exit 1): stderr mentioned exit 124")
        assert not _is_guest_timeout_error(
            "SSH command failed (exit 1): helper reported (exit 124): something"
        )
        assert not _is_guest_timeout_error(
            "SSH command failed (exit 1): An error was encountered processing the command "
            "(domain=NSPOSIXErrorDomain, code=60): Operation timed out"
        )
        assert not _is_guest_timeout_error(
            "SSH command failed (exit 60): launch timed out waiting for app"
        )
        assert not _is_guest_timeout_error(
            "SSH command failed (exit 1): simbox: guest command timed out"
        )

        # 2b. _simctl_cmd honors SIMBOX_DISABLE_DIRECT_SIMCTL=1 and SIMBOX_SIMCTL_BIN=xcrun
        from simbox.iphone import _simctl_cmd

        simctl_snippet = _simctl_cmd("help")
        assert "SIMBOX_DISABLE_DIRECT_SIMCTL:-0" in simctl_snippet
        assert "SIMBOX_SIMCTL_BIN:-" in simctl_snippet
        bin_dir = tmp_path / "simctl_bin"
        bin_dir.mkdir()
        (bin_dir / "xcrun").write_text("#!/bin/sh\necho STUB_XCRUN_$*\n", encoding="utf-8")
        (bin_dir / "xcrun").chmod(0o755)
        proc_simctl = subprocess.run(
            _bash_compat32_argv("-c", simctl_snippet),
            capture_output=True,
            text=True,
            env=_controlled_bash_env(bin_dir),
            timeout=10,
            check=False,
        )
        assert proc_simctl.returncode == 0
        assert proc_simctl.stdout.strip() == "STUB_XCRUN_simctl help"

        # 3. launch_app does NOT unwedge or retry on SSH transport timeout (exit 255 / host timeout)
        ssh = MagicMock(spec=GuestSshClient)
        bridge = IphoneBridge(ssh)
        ssh.run.side_effect = [SshError("SSH command timed out after 70s")]
        with pytest.raises(SshError, match="timed out after 70s"):
            bridge.launch_app(SAMPLE_UDID, "com.x10x.app")
        assert ssh.run.call_count == 1

        # 4. unwedge_launchers validates oversized ints & bools upfront before ssh.run
        ssh.reset_mock(side_effect=True)
        for bad_min in (True, -1, 10**5000):
            with pytest.raises(IphoneBridgeError, match="min_age_seconds"):
                bridge.unwedge_launchers(SAMPLE_UDID, min_age_seconds=bad_min)  # type: ignore[arg-type]
        for bad_rss in (True, 0, -5, 10**5000):
            with pytest.raises(IphoneBridgeError, match="max_rss_kb"):
                bridge.unwedge_launchers(SAMPLE_UDID, max_rss_kb=bad_rss)  # type: ignore[arg-type]
        with pytest.raises(IphoneBridgeError, match="include_daemons"):
            bridge.unwedge_launchers(SAMPLE_UDID, include_daemons="yes")  # type: ignore[arg-type]
        ssh.run.assert_not_called()

        # 5. build_reverse_tunnel_argv rejects str/non-iterable port_specs cleanly
        client = GuestSshClient(SshConfig(port=2222, known_hosts_file=tmp_path / "known_hosts"))
        for bad_specs in ("8081", 123, b"8081"):
            with pytest.raises(SshError, match="port specification"):
                client.build_reverse_tunnel_argv(bad_specs)  # type: ignore[arg-type]

        # 6. wait_ready fails fast on "Too many authentication failures"
        with (
            patch.object(
                client,
                "run",
                side_effect=SshError(
                    "SSH command failed (exit 255): Received disconnect: "
                    "Too many authentication failures"
                ),
            ) as mock_run,
            pytest.raises(SshError, match="rejected authentication"),
        ):
            client.wait_ready(timeout_seconds=120.0, poll_interval=0.0)
        assert mock_run.call_count == 3

    def test_coderabbit_fixes_booted_ambiguity_lone_udid_preflight_budget_and_bootstrap_timeout(
        self, tmp_path: Path
    ) -> None:
        from simbox.iphone import _build_unwedge_shell_script, parse_unwedge_output

        # 1. _build_unwedge_shell_script refuses unresolved "booted"
        with pytest.raises(IphoneBridgeError, match="Resolve 'booted'"):
            _build_unwedge_shell_script(udid="booted")

        # 2. Two booted simulators -> launch_app("booted"), open_url("booted"),
        # and unwedge_launchers("booted") fail BEFORE sending any kill signals.
        two_booted_json = json.dumps(
            {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                        {
                            "udid": SAMPLE_UDID,
                            "name": "iPhone 18 Pro",
                            "state": "Booted",
                            "isAvailable": True,
                        },
                        {
                            "udid": SAMPLE_UDID_2,
                            "name": "iPhone Duo",
                            "state": "Booted",
                            "isAvailable": True,
                        },
                    ]
                }
            }
        )
        ssh = MagicMock(spec=GuestSshClient)
        bridge = IphoneBridge(ssh)
        for fn in (
            lambda: bridge.launch_app("booted", "com.x10x.app"),
            lambda: bridge.open_url("booted", "https://example.com"),
            lambda: bridge.unwedge_launchers("booted"),
        ):
            ssh.reset_mock(side_effect=True)
            ssh.run.side_effect = [_completed(two_booted_json)]
            with pytest.raises(IphoneBridgeError, match="Multiple booted"):
                fn()
            # Only list_devices ran; zero unwedge/simctl commands were sent!
            assert ssh.run.call_count == 1
            assert "list devices --json" in ssh.run.call_args.args[0]

        # 3. Explicit UDID unwedge skips cleanup when lone launchd_sim has NO UUID in argv
        bin_dir = tmp_path / "lone_bin"
        bin_dir.mkdir()
        kill_log = tmp_path / "lone_kill.log"
        kill_log.write_text("", encoding="utf-8")
        (bin_dir / "id").write_text("#!/bin/sh\necho 501\n", encoding="utf-8")
        (bin_dir / "id").chmod(0o755)
        (bin_dir / "ps").write_text(
            "#!/bin/sh\n"
            'case "$*" in\n'
            "  *comm=*) printf '805 1 501 24000 05:00 /Library/Developer/launchd_sim\\n"
            "1035 805 501 352 05:06 xpcproxy_sim\\n' ;;\n"
            "  *args=*) printf '805 1 501 /Library/Developer/launchd_sim\\n"
            "1035 805 501 xpcproxy_sim UIKitApplication:com.apple.OtherSim\\n' ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        (bin_dir / "ps").chmod(0o755)
        log_fn = f'kill() {{ echo "kill $*" >> {shlex.quote(str(kill_log))}; return 0; }}; '
        proc_lone = subprocess.run(
            _bash_compat32_argv(
                "-c",
                log_fn + _build_unwedge_shell_script(udid=SAMPLE_UDID, include_daemons=True),
            ),
            capture_output=True,
            text=True,
            env=_controlled_bash_env(bin_dir),
            timeout=10,
            check=False,
        )
        assert proc_lone.returncode == 0, proc_lone.stderr
        res_lone = parse_unwedge_output(proc_lone.stdout, SAMPLE_UDID)
        assert res_lone.killed_pids == ()
        assert res_lone.scanned == 0
        assert res_lone.skipped_reason == "no_matching_launchd_sim"
        assert res_lone.to_dict()["skipped_reason"] == "no_matching_launchd_sim"
        assert kill_log.read_text(encoding="utf-8") == ""

        # 4. Slow preflight ps scan times out under its own bounded budget and STILL runs launch!
        slow_bin = tmp_path / "slow_bin"
        slow_bin.mkdir()
        (slow_bin / "id").write_text("#!/bin/sh\necho 501\n", encoding="utf-8")
        (slow_bin / "id").chmod(0o755)
        (slow_bin / "ps").write_text("#!/bin/sh\nsleep 20\n", encoding="utf-8")
        (slow_bin / "ps").chmod(0o755)
        (slow_bin / "xcrun").write_text(
            "#!/bin/sh\necho LAUNCHED_OK\nexit 0\n",
            encoding="utf-8",
        )
        (slow_bin / "xcrun").chmod(0o755)
        ssh.reset_mock(side_effect=True)
        captured_cmds: list[str] = []

        def _capture(cmd: str, **_kwargs: object) -> subprocess.CompletedProcess[str]:
            captured_cmds.append(cmd)
            return _completed("com.x10x.app: 42\n")

        ssh.run.side_effect = _capture
        bridge.launch_app(SAMPLE_UDID, "com.x10x.app", timeout=1.0)
        assert len(captured_cmds) == 1
        # Run the generated remote command directly with a hung `ps` -> preflight times out in 1s,
        # `|| true` swallows it, and `xcrun simctl launch` STILL executes and succeeds!
        proc_slow = subprocess.run(
            _bash_compat32_argv("-c", captured_cmds[0]),
            capture_output=True,
            text=True,
            env=_controlled_bash_env(slow_bin),
            timeout=10,
            check=False,
        )
        assert proc_slow.returncode == 0, proc_slow.stderr
        assert "LAUNCHED_OK" in proc_slow.stdout

        # 5. bootstrap-simulator.sh MUST NOT create a simulator when `list devices --json` fails!
        bs_res = importlib.resources.files("simbox.guest").joinpath("bootstrap-simulator.sh")
        with importlib.resources.as_file(bs_res) as bs_path:
            bs_text = bs_path.read_text(encoding="utf-8")
        bs_bin = tmp_path / "bs_bin"
        bs_bin.mkdir()
        bs_log = tmp_path / "bs_calls.log"
        bs_log.write_text("", encoding="utf-8")
        (bs_bin / "xcrun").write_text(
            f'#!/bin/sh\necho "xcrun $*" >> {shlex.quote(str(bs_log))}\n'
            'if [ "$2" = "list" ] && [ "$3" = "runtimes" ]; then\n'
            '  echo \'{"runtimes":[{"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-27-2",'
            '"name":"iOS 27.2","version":"27.2","isAvailable":true,'
            '"supportedDeviceTypes":[{"identifier":"com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro",'
            '"name":"iPhone 18 Pro"}]}]}\'\n'
            "  exit 0\n"
            "fi\n"
            'if [ "$2" = "list" ] && [ "$3" = "devices" ]; then\n'
            "  exit 1\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        (bs_bin / "xcrun").chmod(0o755)
        (bs_bin / "sw_vers").write_text("#!/bin/sh\necho 27.2.1\n", encoding="utf-8")
        (bs_bin / "sw_vers").chmod(0o755)
        (bs_bin / "uname").write_text("#!/bin/sh\necho arm64\n", encoding="utf-8")
        (bs_bin / "uname").chmod(0o755)
        (bs_bin / "xcode-select").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (bs_bin / "xcode-select").chmod(0o755)
        (bs_bin / "xcodebuild").write_text("#!/bin/sh\necho Xcode 27.2\n", encoding="utf-8")
        (bs_bin / "xcodebuild").chmod(0o755)
        (bs_bin / "sudo").write_text(
            f'#!/bin/sh\necho "sudo $*" >> {shlex.quote(str(bs_log))}\nexit 1\n',
            encoding="utf-8",
        )
        (bs_bin / "sudo").chmod(0o755)
        _write_python3_wrapper(bs_bin)
        bs_env = _controlled_bash_env(bs_bin)
        bs_proc = subprocess.run(
            _bash_compat32_argv("-s", "--", "--name", "iPhone 18 Pro"),
            input=bs_text,
            capture_output=True,
            text=True,
            env=bs_env,
            timeout=15,
            check=False,
        )
        assert bs_proc.returncode == 0, bs_proc.stderr
        bs_payload = json.loads(bs_proc.stdout)
        assert bs_payload["simulator"]["boot_status"] == "device_discovery_failed"
        assert bs_payload["simulator"]["created"] is False
        bs_calls = bs_log.read_text(encoding="utf-8")
        assert "create" not in bs_calls
        assert "sudo" not in bs_calls

        # 6. When device discovery fails for "booted", launch_app / open_url skip signaling
        # and still execute the action with "booted", bounded by caller timeout (not 90s).
        ssh.reset_mock(side_effect=True)
        ssh.run.side_effect = [
            SshError("SSH command failed (exit 124): simbox: guest command timed out after 1s"),
            _completed("com.x10x.app: 77\n"),
        ]
        assert bridge.launch_app("booted", "com.x10x.app", timeout=1.0) == "com.x10x.app: 77"
        assert ssh.run.call_count == 2
        assert ssh.run.call_args_list[0].kwargs["timeout"] == pytest.approx(11.0)
        assert "xpcproxy_sim" not in ssh.run.call_args_list[1].args[0]
        assert "simctl launch booted com.x10x.app" in ssh.run.call_args_list[1].args[0]

        # 7. Two-stage host timeout covers preflight + action + grace + both watchdogs' allowance.
        ssh.reset_mock(side_effect=True)
        ssh.run.side_effect = [_completed("com.x10x.app: 88\n")]
        bridge.launch_app(SAMPLE_UDID, "com.x10x.app", timeout=60.0)
        assert ssh.run.call_args.kwargs["timeout"] >= 81.0


def test_bundle_casefold_collisions_and_chained_escape(tmp_path: Path) -> None:
    root = tmp_path / "Unsafe.app"
    sub = root / "Sub"
    sub.mkdir(parents=True)
    (sub / "Hop").symlink_to("..")
    (sub / "link").symlink_to("hop/../outside")
    with pytest.raises(IphoneBridgeError, match="escapes bundle root"):
        _validate_app_bundle_tree(root)
    (sub / "link").unlink()
    (root / "sub").symlink_to("Sub")
    with pytest.raises(IphoneBridgeError, match="collision"):
        _validate_app_bundle_tree(root)


@pytest.mark.parametrize("ancestor", [True, False])
def test_app_upload_refuses_post_validation_link_swap(tmp_path: Path, ancestor: bool) -> None:
    import io

    from simbox.iphone import _write_app_bundle_tar_stream

    app = tmp_path / "Swap.app"
    resources = app / "Resources"
    resources.mkdir(parents=True)
    (resources / "asset").write_bytes(b"safe")
    external = tmp_path / "outside"
    external.mkdir()
    (external / "asset").write_bytes(b"private-data")
    snapshot = _validate_app_bundle_tree(app)
    if ancestor:
        resources.rename(app / "old")
        resources.symlink_to(external)
    else:
        (resources / "asset").unlink()
        (resources / "asset").symlink_to(external / "asset")
    output = io.BytesIO()
    with pytest.raises(IphoneBridgeError):
        _write_app_bundle_tar_stream(app, output, snapshot=snapshot)
    assert b"private-data" not in output.getvalue()
