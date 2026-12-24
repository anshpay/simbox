"""Unit tests for simbox.config ($XDG_CONFIG_HOME/simbox/config.toml & precedence)."""

from __future__ import annotations

import pwd
from pathlib import Path

import pytest

from simbox.config import (
    SIMBOX_CONFIG_ENV,
    SimboxConfig,
    default_config_path,
    load_config,
    resolve_option,
)
from simbox.errors import SimboxError


def _missing_uid(_uid: int) -> pwd.struct_passwd:
    raise KeyError("no such uid")


class TestConfigLoading:
    def test_missing_default_config_returns_empty(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv(SIMBOX_CONFIG_ENV, raising=False)
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
        assert default_config_path() == tmp_path / "xdg" / "simbox" / "config.toml"
        cfg = load_config()
        assert cfg == SimboxConfig()

    def test_explicit_missing_config_raises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        missing = tmp_path / "does-not-exist.toml"
        with pytest.raises(SimboxError, match="not found"):
            load_config(missing)

        monkeypatch.setenv(SIMBOX_CONFIG_ENV, str(missing))
        with pytest.raises(SimboxError, match="not found"):
            load_config()

    def test_flat_and_sectioned_config_parsing(self, tmp_path: Path) -> None:
        cfg_file = tmp_path / "config.toml"
        cfg_file.write_text(
            """
gpu = "nvidia"
profile = "macos27-arm64"
vm_name = "macos27"
device = "iPhone 17 Pro"
ssh_user = "devuser"
timeout = 45.5

[upstream]
x86sim_tag = "v0.12.6"
reims_tag = "v0.4.0"
""".strip()
            + "\n",
            encoding="utf-8",
        )
        cfg = load_config(cfg_file)
        assert cfg.gpu == "nvidia"
        assert cfg.profile == "macos27-arm64"
        assert cfg.vm_name == "macos27"
        assert cfg.device == "iPhone 17 Pro"
        assert cfg.ssh_user == "devuser"
        assert cfg.timeout == 45.5
        assert cfg.x86sim_tag == "v0.12.6"
        assert cfg.reims_tag == "v0.4.0"
        assert cfg.source_path == cfg_file
        assert cfg.to_dict()["ssh_user"] == "devuser"

    def test_invalid_toml_or_values_raise_simbox_error(self, tmp_path: Path) -> None:
        bad_toml = tmp_path / "bad.toml"
        bad_toml.write_text("gpu = [unclosed\n", encoding="utf-8")
        with pytest.raises(SimboxError, match="Failed to read or parse"):
            load_config(bad_toml)

        bad_vm = tmp_path / "bad_vm.toml"
        bad_vm.write_text('vm_name = "../escape"\n', encoding="utf-8")
        with pytest.raises(SimboxError, match="Invalid"):
            load_config(bad_vm)

        bad_timeout = tmp_path / "bad_timeout.toml"
        bad_timeout.write_text("timeout = -5\n", encoding="utf-8")
        with pytest.raises(SimboxError, match="timeout"):
            load_config(bad_timeout)

        bad_user = tmp_path / "bad_user.toml"
        bad_user.write_text('ssh_user = "bad user!"\n', encoding="utf-8")
        with pytest.raises(SimboxError, match="SSH username"):
            load_config(bad_user)

    def test_resolve_setting_precedence_cli_env_config_default(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SIMBOX_TEST_PRECEDENCE", "from-env")
        assert (
            resolve_option(
                cli_value="from-cli",
                env_var="SIMBOX_TEST_PRECEDENCE",
                config_value="from-config",
                default="from-default",
            )
            == "from-cli"
        )
        assert (
            resolve_option(
                cli_value=None,
                env_var="SIMBOX_TEST_PRECEDENCE",
                config_value="from-config",
                default="from-default",
            )
            == "from-env"
        )
        monkeypatch.delenv("SIMBOX_TEST_PRECEDENCE")
        assert (
            resolve_option(
                cli_value=None,
                env_var="SIMBOX_TEST_PRECEDENCE",
                config_value="from-config",
                default="from-default",
            )
            == "from-config"
        )
        assert (
            resolve_option(
                cli_value=None,
                env_var="SIMBOX_TEST_PRECEDENCE",
                config_value=None,
                default="from-default",
            )
            == "from-default"
        )

    def test_dangling_symlink_and_leading_dash_rejected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg_dir = tmp_path / "xdg" / "simbox"
        cfg_dir.mkdir(parents=True)
        dangling = cfg_dir / "config.toml"
        dangling.symlink_to(tmp_path / "missing-target.toml")
        monkeypatch.delenv(SIMBOX_CONFIG_ENV, raising=False)
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
        with pytest.raises(SimboxError, match="Failed to read or parse"):
            load_config()

        dash_cfg = tmp_path / "dash.toml"
        dash_cfg.write_text('gpu = "--evil"\n', encoding="utf-8")
        with pytest.raises(SimboxError, match="must not start with"):
            load_config(dash_cfg)

    def test_cli_end_to_end_config_and_env_precedence(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from unittest.mock import MagicMock, patch

        from simbox.cli import main

        cfg = tmp_path / "config.toml"
        cfg.write_text(
            'profile = "macos27-arm64"\nvm_name = "myvm"\nssh_user = "cfguser"\n',
            encoding="utf-8",
        )
        monkeypatch.setenv(SIMBOX_CONFIG_ENV, str(cfg))

        mock_report = MagicMock(ok=True)
        mock_report.to_dict.return_value = {"ok": True}
        with patch("simbox.cli.run_doctor", return_value=mock_report) as mock_doc:
            assert main(["doctor", "--json"]) == 0
            assert mock_doc.call_args.kwargs["profile_name"] == "macos27-arm64"

            monkeypatch.setenv("SIMBOX_PROFILE", "macos26-x64")
            assert main(["doctor", "--json"]) == 0
            assert mock_doc.call_args.kwargs["profile_name"] == "macos26-x64"

            assert main(["doctor", "--profile", "macos27-x64-hybrid", "--json"]) == 0
            assert mock_doc.call_args.kwargs["profile_name"] == "macos27-x64-hybrid"

        with patch("simbox.cli.VmManager.show_vm", return_value="VM: myvm\n") as mock_show:
            assert main(["vm", "show"]) == 0
            mock_show.assert_called_once_with("myvm")

        # Non-directory ancestor (ENOTDIR) must fail closed via os.lstat instead of silent empty.
        not_a_dir = tmp_path / "plainfile"
        not_a_dir.write_text("x", encoding="utf-8")
        with pytest.raises(SimboxError, match="Failed to inspect"):
            load_config(not_a_dir / "config.toml")

        # `native gpus` read-only listing must ignore spaced `config.device`.
        cfg.write_text('device = "iPhone 17 Pro"\ntimeout = 42.0\n', encoding="utf-8")
        mock_gpu_rep = MagicMock()
        mock_gpu_rep.to_dict.return_value = {"gpus": []}
        with patch(
            "simbox.cli.NativeSimulatorClient.list_gpus", return_value=mock_gpu_rep
        ) as mock_gpus:
            assert main(["native", "gpus", "--json"]) == 0
            mock_gpus.assert_called_once_with(device=None)

        # `iphone launch` must honor `config.timeout`.
        with patch("simbox.cli.IphoneBridge.launch_app", return_value="ok\n") as mock_launch:
            assert main(["iphone", "launch", "myvm", "booted", "com.example.App"]) == 0
            assert mock_launch.call_args.kwargs["timeout"] == 42.0

        # `vm register` must NOT pass config.profile / config.ssh_user to clobber existing state.
        cfg.write_text('profile = "macos27-arm64"\nssh_user = "cfguser"\n', encoding="utf-8")
        existing = MagicMock(
            name="old-x64",
            profile="macos26-x64",
            arch="x86_64",
            ssh_port=2222,
            ssh_user="origuser",
            ssh_identity=None,
        )
        existing.to_dict.return_value = {"name": "old-x64"}
        with patch("simbox.cli.VmManager.register_existing_vm", return_value=existing) as mock_reg:
            assert main(["vm", "register", "old-x64", "--notes", "updated", "--json"]) == 0
            assert mock_reg.call_args.kwargs["profile_name"] is None
            assert mock_reg.call_args.kwargs["ssh_user"] is None
            assert mock_reg.call_args.kwargs["default_ssh_user"] == "cfguser"

    def test_dev_and_turbo_config_env_cli_precedence_and_defaults(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        from unittest.mock import MagicMock, patch

        from simbox.cli import main

        cfg = tmp_path / "config.toml"
        cfg.write_text('device = "iphone18"\ntimeout = 77.5\n', encoding="utf-8")
        monkeypatch.setenv(SIMBOX_CONFIG_ENV, str(cfg))

        fake_client = MagicMock()
        fake_client.dev_build.return_value = "built"
        fake_client.dev_run.return_value = "ran"
        fake_client.dev_test.return_value = (True, "passed")
        fake_client.dev_setup.return_value = "setup ok"
        fake_client.dev_pod.return_value = "pod ok"
        fake_client.pool_up.return_value = {"pool": "pool"}
        fake_client.wait_for.return_value = "matched"
        fake_client.expect.return_value = (True, "ok")
        fake_client.serve_link.return_value = "https://example.invalid/link"
        fake_client.install_app_smart.return_value = {"skipped": False, "output": "installed"}

        with patch("simbox.cli.NativeTurboClient", return_value=fake_client):
            # 1. config.toml applies to dev build/run/test & turbo commands.
            assert main(["dev", "build", "--json"]) == 0
            assert fake_client.dev_build.call_args.kwargs["device"] == "iphone18"
            assert fake_client.dev_build.call_args.kwargs["timeout"] == 77.5

            assert main(["dev", "run", "--json"]) == 0
            assert fake_client.dev_run.call_args.kwargs["device"] == "iphone18"
            assert fake_client.dev_run.call_args.kwargs["timeout"] == 77.5

            assert main(["dev", "test", "--json"]) == 0
            assert fake_client.dev_test.call_args.kwargs["device"] == "iphone18"
            assert fake_client.dev_test.call_args.kwargs["timeout"] == 77.5

            # dev build --platform must NOT inject config.device (would conflict).
            assert main(["dev", "build", "--platform", "tvos", "--json"]) == 0
            assert fake_client.dev_build.call_args.kwargs["device"] is None
            assert fake_client.dev_build.call_args.kwargs["platform_name"] == "tvos"
            assert fake_client.dev_build.call_args.kwargs["timeout"] == 77.5

            # dev setup --device is hardware model for --ipsw; config.device must NOT be injected.
            assert main(["dev", "setup", "verify", "--json"]) == 0
            assert fake_client.dev_setup.call_args.kwargs["device_model"] is None
            assert fake_client.dev_setup.call_args.kwargs["timeout"] == 77.5

            assert main(["turbo", "pool", "up", "2", "--json"]) == 0
            assert fake_client.pool_up.call_args.kwargs["timeout"] == 77.5

            assert main(["turbo", "wait-for", "iphone18", "Home", "--json"]) == 0
            assert fake_client.wait_for.call_args.kwargs["wait_seconds"] == 77.5

            assert main(["turbo", "expect", "iphone18", "Home", "--json"]) == 0
            assert fake_client.expect.call_args.kwargs["wait_seconds"] == 77.5

            assert main(["turbo", "serve", "link", "--json"]) == 0
            assert fake_client.serve_link.call_args.kwargs["device"] == "iphone18"

            assert (
                main(["turbo", "app-cache", "install", "iphone18", "/tmp/App.app", "--json"]) == 0
            )
            assert fake_client.install_app_smart.call_args.kwargs["timeout"] == 77.5

            # 2. Environment variables override config.toml.
            monkeypatch.setenv("SIMBOX_DEVICE", "ipad13")
            monkeypatch.setenv("SIMBOX_TIMEOUT", "123.0")
            assert main(["dev", "run", "--json"]) == 0
            assert fake_client.dev_run.call_args.kwargs["device"] == "ipad13"
            assert fake_client.dev_run.call_args.kwargs["timeout"] == 123.0

            assert main(["turbo", "serve", "link", "--json"]) == 0
            assert fake_client.serve_link.call_args.kwargs["device"] == "ipad13"

            assert main(["turbo", "wait-for", "iphone18", "Home", "--json"]) == 0
            assert fake_client.wait_for.call_args.kwargs["wait_seconds"] == 123.0

            # 3. CLI flags override both env vars and config.toml.
            assert main(["dev", "run", "--device", "watch4", "--timeout", "19.5", "--json"]) == 0
            assert fake_client.dev_run.call_args.kwargs["device"] == "watch4"
            assert fake_client.dev_run.call_args.kwargs["timeout"] == 19.5

            assert main(["turbo", "serve", "link", "--device", "tv4k", "--json"]) == 0
            assert fake_client.serve_link.call_args.kwargs["device"] == "tv4k"

            assert (
                main(["turbo", "wait-for", "iphone18", "Home", "--timeout", "5.5", "--json"]) == 0
            )
            assert fake_client.wait_for.call_args.kwargs["wait_seconds"] == 5.5

            # 4. Command defaults are preserved when config and env are unset.
            monkeypatch.delenv("SIMBOX_DEVICE")
            monkeypatch.delenv("SIMBOX_TIMEOUT")
            monkeypatch.delenv(SIMBOX_CONFIG_ENV)
            monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "empty-xdg"))

            assert main(["dev", "build", "--json"]) == 0
            assert fake_client.dev_build.call_args.kwargs["device"] is None
            assert fake_client.dev_build.call_args.kwargs["timeout"] == 1800.0

            assert main(["dev", "pod", "--json", "--", "install"]) == 0
            assert fake_client.dev_pod.call_args.kwargs["timeout"] == 600.0

            assert main(["turbo", "pool", "up", "1", "--json"]) == 0
            assert fake_client.pool_up.call_args.kwargs["timeout"] == 600.0

            assert main(["turbo", "wait-for", "iphone18", "Home", "--json"]) == 0
            assert fake_client.wait_for.call_args.kwargs["wait_seconds"] == 15.0

            assert main(["turbo", "expect", "iphone18", "Home", "--json"]) == 0
            assert fake_client.expect.call_args.kwargs["wait_seconds"] == 10.0

            assert (
                main(["turbo", "app-cache", "install", "iphone18", "/tmp/App.app", "--json"]) == 0
            )
            assert fake_client.install_app_smart.call_args.kwargs["timeout"] == 300.0

            assert main(["turbo", "serve", "link", "--json"]) == 0
            assert fake_client.serve_link.call_args.kwargs["device"] is None
        capsys.readouterr()

        # turbo app-cache clear without --device must NOT inject config.device (clears all).
        monkeypatch.setenv(SIMBOX_CONFIG_ENV, str(cfg))
        with patch("simbox.turbo.macho.clear_app_bundle_cache", return_value=2) as mock_clear:
            assert main(["turbo", "app-cache", "clear", "--json"]) == 0
            assert mock_clear.call_args.kwargs["device"] is None
        capsys.readouterr()

        # Non-native macOS simctl display name in config.toml (e.g. "iPhone 17 Pro") must NOT
        # be forwarded implicitly to native dev/turbo commands, while explicit --device / env
        # overrides still pass through unchanged.
        mac_cfg = tmp_path / "mac-device.toml"
        mac_cfg.write_text('device = "iPhone 17 Pro"\n', encoding="utf-8")
        monkeypatch.setenv(SIMBOX_CONFIG_ENV, str(mac_cfg))
        with patch("simbox.cli.NativeTurboClient", return_value=fake_client):
            assert main(["dev", "build", "--json"]) == 0
            assert fake_client.dev_build.call_args.kwargs["device"] is None
            assert main(["dev", "run", "--json"]) == 0
            assert fake_client.dev_run.call_args.kwargs["device"] is None
            assert main(["dev", "test", "--json"]) == 0
            assert fake_client.dev_test.call_args.kwargs["device"] is None
            assert main(["turbo", "serve", "link", "--json"]) == 0
            assert fake_client.serve_link.call_args.kwargs["device"] is None
            # With --control, never silently drop config.device and widen link scope to all devices.
            assert main(["turbo", "serve", "link", "--control", "--json"]) == 0
            assert fake_client.serve_link.call_args.kwargs["device"] == "iPhone 17 Pro"

            assert main(["dev", "build", "--device", "iPhone 17 Pro", "--json"]) == 0
            assert fake_client.dev_build.call_args.kwargs["device"] == "iPhone 17 Pro"
        capsys.readouterr()

    @pytest.mark.parametrize(
        "argv",
        [
            ["dev", "status", "--json"],
            ["turbo", "frozen", "--json"],
            ["host", "tune", "--json"],
            ["drivers", "inspect", "--json"],
        ],
    )
    def test_invalid_simbox_config_not_silently_ignored_on_dev_turbo_host_drivers(
        self,
        argv: list[str],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        import json

        from simbox.cli import main

        bad_cfg = tmp_path / "broken.toml"
        bad_cfg.write_text('timeout = "not-a-number"\n', encoding="utf-8")
        monkeypatch.setenv(SIMBOX_CONFIG_ENV, str(bad_cfg))

        rc = main(argv)
        assert rc == 1
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is False
        assert "timeout" in payload["error"]

    @pytest.mark.parametrize("bad_timeout", ["0", "-1", "nan", "inf"])
    def test_cli_timeout_rejects_non_positive_and_non_finite_values_early(
        self,
        bad_timeout: str,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        import json

        from simbox.cli import main

        for argv in (
            ["dev", "build", "--timeout", bad_timeout, "--json"],
            [
                "turbo",
                "app-cache",
                "install",
                "iphone18",
                "/tmp/App.app",
                "--if-changed",
                "--timeout",
                bad_timeout,
                "--json",
            ],
        ):
            rc = main(argv)
            assert rc == 1
            payload = json.loads(capsys.readouterr().out)
            assert payload["ok"] is False
            assert payload["type"] == "SimboxError"
            assert "--timeout" in payload["error"]


class TestConfigHomeResolution:
    def test_unresolvable_home_raises_structured_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv(SIMBOX_CONFIG_ENV, raising=False)
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        monkeypatch.delenv("HOME", raising=False)
        monkeypatch.setattr(pwd, "getpwuid", _missing_uid)

        with pytest.raises(SimboxError, match="config directory") as exc_info:
            default_config_path()
        assert exc_info.value.hint

        with pytest.raises(SimboxError, match="config directory"):
            load_config()

    def test_control_chars_in_xdg_config_home_raise_structured_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv(SIMBOX_CONFIG_ENV, raising=False)
        monkeypatch.setattr("simbox.paths.os.environ", {"XDG_CONFIG_HOME": "/tmp/bad\x00config"})

        with pytest.raises(SimboxError, match="config directory") as exc_info:
            default_config_path()
        assert exc_info.value.hint
