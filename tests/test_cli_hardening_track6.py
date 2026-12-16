"""Deterministic regression tests for CLI hardening, completions, DAG, and JSON contracts."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import simbox
import simbox._png
import simbox.core.fs
from simbox.cli import build_parser, main
from simbox.cli.common import parse_kv_pairs, print_json
from simbox.cli.completion import generate_completion
from simbox.cli.fabric_common import build_optional_remote_client, load_optional_spec
from simbox.core.validate import strict_json_loads
from simbox.errors import ExitCode, FabricError, SimboxError
from simbox.fabric.models import BackendKind

_REAL_SHUTIL_WHICH = shutil.which


class TestCliWorkflowAndSweepContracts:
    def test_workflow_parent_json_flag_preserved_for_list_and_run(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        spec_file = tmp_path / "simbox.toml"
        spec_file.write_text(
            """
schema_version = 1

[devices.phone]
platform = "ios"
preset = "iphone-18-pro"

[workflows.unit]
kind = "test"
device = "phone"
command = ["swift", "test"]
""",
            encoding="utf-8",
        )

        assert main(["workflow", "--json", "list", "--spec", str(spec_file)]) == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is True
        assert payload["workflows"][0]["name"] == "unit"

        parser = build_parser()
        parsed_run = parser.parse_args(["workflow", "--json", "run", "unit"])
        assert parsed_run.json is True

    def test_no_spec_sweep_restores_valid_default_preset_for_ios_and_android(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with (
            patch("simbox.cli.discover_project_spec", return_value=None),
            patch("simbox.cli.run_visual_sweep") as run_sweep,
        ):
            run_sweep.return_value.ok = True
            run_sweep.return_value.dry_run = True
            run_sweep.return_value.to_dict.return_value = {"ok": True}

            assert main(["sweep", "--bundle-id", "com.example.App", "--dry-run", "--json"]) == 0
            ios_plan = run_sweep.call_args.args[1]
            assert ios_plan.platform == "ios"
            assert ios_plan.preset == "iphone-18-pro"
            capsys.readouterr()

            assert (
                main(
                    [
                        "sweep",
                        "--platform",
                        "android",
                        "--backend",
                        "android",
                        "--bundle-id",
                        "com.example.app",
                        "--dry-run",
                        "--json",
                    ]
                )
                == 0
            )
            android_plan = run_sweep.call_args.args[1]
            assert android_plan.platform == "android"
            assert android_plan.preset == "default"

    def test_sweep_rejects_html_report_targeting_app_or_spec_before_run(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        apk_file = tmp_path / "demo.apk"
        apk_file.write_bytes(b"PK\x03\x04")
        app_bundle = tmp_path / "Demo.app"
        app_bundle.mkdir()
        inside_app = app_bundle / "report.html"
        spec_file = tmp_path / "simbox.toml"
        spec_file.write_text(
            """
schema_version = 1

[devices.phone]
platform = "ios"
preset = "iphone-18-pro"
""",
            encoding="utf-8",
        )

        with (
            patch("simbox.cli.discover_project_spec", return_value=None),
            patch("simbox.cli.run_visual_sweep") as run_sweep,
        ):
            rc1 = main(
                [
                    "sweep",
                    "--platform",
                    "android",
                    "--app",
                    str(apk_file),
                    "--html-report",
                    str(apk_file),
                    "--json",
                ]
            )
            assert rc1 == 1
            assert "--app" in json.loads(capsys.readouterr().out)["error"]

            rc2 = main(
                [
                    "sweep",
                    "--app",
                    str(app_bundle),
                    "--html-report",
                    str(inside_app),
                    "--json",
                ]
            )
            assert rc2 == 1
            assert "--app" in json.loads(capsys.readouterr().out)["error"]

            rc3 = main(
                [
                    "sweep",
                    "--spec",
                    str(spec_file),
                    "--bundle-id",
                    "com.example.App",
                    "--html-report",
                    str(spec_file),
                    "--json",
                ]
            )
            assert rc3 == 1
            assert "--spec" in json.loads(capsys.readouterr().out)["error"]
            run_sweep.assert_not_called()

    @pytest.mark.parametrize("command", ["build", "test"])
    def test_build_and_test_allow_macos_platform_with_linux_backend_preference(
        self, command: str
    ) -> None:
        with (
            patch("simbox.cli.discover_project_spec", return_value=None),
            patch("simbox.cli.run_fabric_step") as step,
        ):
            step.return_value.ok = True
            step.return_value.to_dict.return_value = {"ok": True}
            rc = main(
                [
                    command,
                    "--backend",
                    "linux-x86sim",
                    "--platform",
                    "macos",
                    "--json",
                    "--",
                    "swift",
                    command,
                ]
            )
            assert rc == 0
            req = step.call_args.args[1]
            assert req.platform == "macos"
            assert req.preferred_backends == (BackendKind.LINUX_X86SIM,)

    def test_load_optional_spec_expands_tilde_and_reads_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_home = tmp_path / "home"
        fake_home.mkdir()
        monkeypatch.setenv("HOME", str(fake_home))
        toml_body = (
            "schema_version = 1\n\n"
            "[devices.phone]\n"
            'platform = "ios"\n'
            'preset = "iphone-18-pro"\n\n'
            "[sweeps.smoke]\n"
            'devices = ["phone"]\n'
            'appearances = ["dark"]\n'
        )
        (fake_home / "simbox.toml").write_text(toml_body, encoding="utf-8")

        spec, text = load_optional_spec("~/simbox.toml", include_text=True)
        assert spec is not None
        assert text == toml_body

        spec_only, no_text = load_optional_spec("~/simbox.toml", include_text=False)
        assert spec_only is not None
        assert no_text is None

    def test_empty_console_flag_rejected_even_when_env_set(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SIMBOX_CONSOLE_URL", "https://console.example.com")
        monkeypatch.setenv("SIMBOX_AUTH_TOKEN", "secret-token")
        for raw in ("", "   "):
            ns = argparse.Namespace(console=raw, token_env="SIMBOX_AUTH_TOKEN")  # noqa: S106
            with pytest.raises(FabricError, match="Invalid --console"):
                build_optional_remote_client(ns)

    def test_stdin_token_read_errors_raise_fabric_error(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        class _BrokenStdin:
            def readline(self, _limit: int = -1) -> str:
                raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")

        monkeypatch.setattr("sys.stdin", _BrokenStdin())
        ns = argparse.Namespace(console="https://console.example.com", token_env="-")  # noqa: S106
        with pytest.raises(FabricError, match="Failed to read bearer token from stdin"):
            build_optional_remote_client(ns)

        with patch("simbox.cli.discover_project_spec", return_value=None):
            rc = main(
                [
                    "build",
                    "--console",
                    "https://console.example.com",
                    "--token-env",
                    "-",
                    "--json",
                    "--",
                    "swift",
                    "build",
                ]
            )
        assert rc == 1
        err = json.loads(capsys.readouterr().out)
        assert err["ok"] is False
        assert err["type"] == "FabricError"

    def test_max_concurrency_requires_shards_and_defaults_to_four(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with patch("simbox.cli.discover_project_spec", return_value=None):
            for bad_val in ("2", "0"):
                rc = main(["test", "--max-concurrency", bad_val, "--json", "--", "swift", "test"])
                assert rc == 1
                err = json.loads(capsys.readouterr().out)
                assert "--max-concurrency" in err["error"]

            with patch("simbox.fabric.sharding.run_sharded_test_step") as run_sharded:
                run_sharded.return_value = ()
                rc = main(
                    [
                        "test",
                        "--shards",
                        "2",
                        "--shard-target",
                        "SuiteA",
                        "--dry-run",
                        "--json",
                        "--",
                        "swift",
                        "test",
                    ]
                )
                assert rc == 0
                assert run_sharded.call_args.kwargs["max_concurrency"] == 4


class TestCliErrorsPassthroughAndJson:
    def test_broken_pipe_during_parse_args_returns_141(self) -> None:
        with patch("argparse.ArgumentParser.print_help", side_effect=BrokenPipeError):
            assert main(["--help"]) == int(ExitCode.BROKEN_PIPE)

    def test_usage_error_emits_structured_json_when_json_requested_before_double_dash(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rc = main(["build", "--json", "--unknown-flag-xyz"])
        assert rc == int(ExitCode.USAGE_ERROR)
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is False
        assert payload["type"] == "UsageError"
        assert "--unknown-flag-xyz" in payload["error"]

        with pytest.raises(SystemExit) as excinfo:
            main(["build", "--unknown-flag-xyz", "--", "--json"])
        assert excinfo.value.code == 2

    def test_passthrough_consumes_exactly_one_double_dash(self) -> None:
        with (
            patch("simbox.cli.discover_project_spec", return_value=None),
            patch("simbox.cli.run_visual_sweep") as run_sweep,
        ):
            run_sweep.return_value.ok = True
            run_sweep.return_value.dry_run = True
            run_sweep.return_value.to_dict.return_value = {"ok": True}
            assert (
                main(["sweep", "--bundle-id", "com.a", "--dry-run", "--json", "--", "--", "--flag"])
                == 0
            )
            assert run_sweep.call_args.args[1].launch_args == ("--", "--flag")

        with (
            patch("simbox.cli.discover_project_spec", return_value=None),
            patch("simbox.cli.bind_agent_device_session") as bind_ad,
            patch("simbox.cli.run_agent_device_command") as run_ad,
        ):
            run_ad.return_value.ok = True
            run_ad.return_value.detail = "ok"
            assert (
                main(["interop", "agent-device", "run", "dev", "open", "--", "--", "--flag"]) == 0
            )
            assert bind_ad.called
            assert run_ad.call_args.kwargs["args"] == ("--", "--flag")

        with (
            patch("simbox.cli.discover_project_spec", return_value=None),
            patch("simbox.cli.run_xtool_command") as run_xt,
        ):
            run_xt.return_value.ok = True
            run_xt.return_value.detail = "ok"
            assert main(["interop", "xtool", "run", "build", "--", "--", "--flag"]) == 0
            assert run_xt.call_args.kwargs["extra_args"] == ("--", "--flag")

        fake_client = MagicMock()
        fake_client.dev_nosdk.return_value = "ok"
        with patch("simbox.cli.NativeTurboClient", return_value=fake_client):
            assert main(["dev", "nosdk", "cc", "--", "--", "--flag"]) == 0
            assert fake_client.dev_nosdk.call_args.args[1] == ["--", "--flag"]

    def test_parse_kv_pairs_rejects_empty_keys(self) -> None:
        for bad in ("=foo", "   =foo", "="):
            with pytest.raises(SimboxError, match="non-empty KEY"):
                parse_kv_pairs([bad])

    def test_strict_json_loads_rejects_overflowing_floats_and_print_json_translates_nan(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        for raw in ('{"v": 1e999}', '{"v": -1e999}'):
            with pytest.raises(ValueError, match="Non-finite JSON float"):
                strict_json_loads(raw)
        assert strict_json_loads('{"v": 1.5}') == {"v": 1.5}

        with pytest.raises(SimboxError, match="Failed to serialize output as JSON"):
            print_json({"bad": float("nan")})

        with patch("simbox.cli.run_doctor") as mock_doc:
            mock_doc.return_value.to_dict.return_value = {"bad": float("inf")}
            assert main(["doctor", "--json"]) == 1
            err = json.loads(capsys.readouterr().out)
            assert err["ok"] is False
            assert err["type"] == "SimboxError"


class TestCompletionsStartupAndDag:
    def test_fish_completion_uses_exact_command_path_not_flat_subcommand_match(self) -> None:
        script = generate_completion(build_parser(), "fish")
        assert "function __simbox_cmd_path" in script
        assert "function __simbox_is_path" in script
        assert "__fish_seen_subcommand_from" not in script
        assert "'__simbox_is_path \"simbox test\"' -l 'shards'" in script
        assert "'__simbox_is_path \"simbox dev test\"' -l 'shards'" not in script

    def test_bash_and_zsh_completions_stop_after_double_dash(self) -> None:
        parser = build_parser()
        bash_script = generate_completion(parser, "bash")
        zsh_script = generate_completion(parser, "zsh")
        assert "--) return 0 ;;" in bash_script
        assert '[[ "$word" == "--" ]] && return 0' in zsh_script

        bash = _REAL_SHUTIL_WHICH("bash", path="/usr/bin:/bin")
        if bash is not None:
            probe = (
                bash_script
                + "\nCOMP_WORDS=(simbox build -- --)\nCOMP_CWORD=3\n"
                + '_simbox_complete\nprintf "%s" "${#COMPREPLY[@]}"\n'
            )
            proc = subprocess.run(
                [bash, "-c", probe],
                capture_output=True,
                text=True,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                timeout=10,
                check=False,
            )
            assert proc.returncode == 0, proc.stderr
            assert proc.stdout == "0"

    def test_version_fast_path_skips_build_parser(self, capsys: pytest.CaptureFixture[str]) -> None:
        with patch("simbox.cli.app.build_parser", side_effect=AssertionError("should not run")):
            for flag in ("--version", "-V"):
                with pytest.raises(SystemExit) as excinfo:
                    main([flag])
                assert excinfo.value.code == 0
                assert capsys.readouterr().out.strip() == f"simbox {simbox.get_version()}"

            assert main(["version"]) == 0
            assert capsys.readouterr().out.strip() == f"simbox {simbox.get_version()}"

        parser = build_parser()
        with pytest.raises(SystemExit) as excinfo:
            parser.parse_args(["-V"])
        assert excinfo.value.code == 0
        assert capsys.readouterr().out.strip() == f"simbox {simbox.get_version()}"

    def test_png_constant_reexported_from_core_fs_and_conftest_clears_env(self) -> None:
        assert simbox.core.fs.MAX_PNG_FILE_BYTES == simbox._png.MAX_PNG_FILE_BYTES
        for var in (
            "SIMBOX_CONSOLE_URL",
            "SIMBOX_JOIN_CODE",
            "SIMBOX_CGROUP_FREEZE_EXCLUSIVE",
            "TART_HOME",
            "MESA_SHADER_CACHE_DISABLE",
        ):
            assert var not in os.environ
