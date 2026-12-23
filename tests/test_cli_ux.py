"""Unit tests for CLI UX: logging flags, NO_COLOR, completions, version, and exit codes."""

from __future__ import annotations

import errno
import io
import json
import logging
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

import simbox
from simbox.cli import build_parser, main
from simbox.cli.common import parse_kv_pairs
from simbox.cli.completion import SUPPORTED_SHELLS, generate_completion
from simbox.errors import (
    EngineInstallError,
    ExitCode,
    HostCheckError,
    IphoneBridgeError,
    SimboxError,
    SshError,
    classify_error_exit_code,
)
from simbox.logging_setup import configure_logging, resolve_log_level, should_use_color

_REAL_SHUTIL_WHICH = shutil.which


@pytest.mark.parametrize("path", [["dev", "pod", "install"], ["build", "swift", "build"]])
def test_help_never_dispatches_remainder(
    path: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with patch("simbox.cli.app._handle_command") as dispatch:
        with pytest.raises(SystemExit) as error:
            main(["help", *path])
        assert error.value.code == 2
        assert "unknown help topic" in capsys.readouterr().err
        assert main(["-v", "help", "dev", "pod"]) == 0
        assert "usage: simbox dev pod" in capsys.readouterr().out
        dispatch.assert_not_called()


def test_command_help_flush_failure(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("sys.stdout", encoding="utf-8") as output:
        output.flush.side_effect = OSError(errno.ENOSPC, "No space left on device")
        assert main(["help", "status"]) == ExitCode.GENERAL_ERROR
    assert capsys.readouterr().err.splitlines() == [
        "error: cannot write to stdout: [Errno 28] No space left on device"
    ]


def test_python_only_simspec_guidance(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["verify", "--spec=sample.simspec", "--json"]) == ExitCode.USAGE_ERROR
    result = json.loads(capsys.readouterr().out)
    assert not result["ok"]
    assert "simbox-v2 verify --spec FILE.simspec --world WORLD" in result["error"]


class TestLoggingAndColor:
    def test_resolve_log_level_mapping(self) -> None:
        assert resolve_log_level() == logging.WARNING
        assert resolve_log_level(verbose=1) == logging.INFO
        assert resolve_log_level(verbose=2) == logging.DEBUG
        assert resolve_log_level(debug=True) == logging.DEBUG
        assert resolve_log_level(quiet=True) == logging.ERROR

    def test_no_color_and_non_tty_disable_ansi(self, monkeypatch: pytest.MonkeyPatch) -> None:
        buf = io.StringIO()
        assert should_use_color(buf) is False

        class _FakeTty(io.StringIO):
            def isatty(self) -> bool:
                return True

        tty = _FakeTty()
        monkeypatch.delenv("NO_COLOR", raising=False)
        monkeypatch.setenv("TERM", "xterm-256color")
        assert should_use_color(tty) is True

        monkeypatch.setenv("NO_COLOR", "1")
        assert should_use_color(tty) is False

        monkeypatch.delenv("NO_COLOR")
        monkeypatch.setenv("TERM", "dumb")
        assert should_use_color(tty) is False

    def test_configure_logging_is_idempotent_and_respects_verbosity(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        buf = io.StringIO()
        assert configure_logging(verbose=1, stream=buf) == logging.INFO
        assert configure_logging(debug=True, stream=buf) == logging.DEBUG

        pkg_logger = logging.getLogger("simbox")
        cli_handlers = [h for h in pkg_logger.handlers if getattr(h, "_simbox_cli_handler", False)]
        assert len(cli_handlers) == 1

        pkg_logger.debug("diagnostic message")
        assert "DEBUG [simbox] diagnostic message" in buf.getvalue()
        assert "\033[" not in buf.getvalue()


class TestShellCompletions:
    @pytest.mark.parametrize("shell", SUPPORTED_SHELLS)
    def test_generate_completion_contains_subcommands(
        self, shell: str, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rc = main(["completion", shell])
        assert rc == 0
        out = capsys.readouterr().out
        assert "simbox" in out
        assert ("-l 'world'" if shell == "fish" else "--world") in out
        for expected in (
            "snap",
            "fork",
            "recover-staging",
            "chaos",
            "diff",
            "equiv",
            "shrink",
            "bisect",
            "driver",
            "play",
            "init-spec",
            "mcp",
            "doctor",
            "vm",
            "iphone",
            "native",
            "turbo",
            "dev",
            "completion",
        ):
            assert expected in out

    def test_bash_completion_structure_is_deterministic_without_host_shell(self) -> None:
        script = generate_completion(build_parser(), "bash")
        assert script.startswith(
            "# bash completion for simbox (generated by `simbox completion bash`)"
        )
        assert "_simbox_complete() {" in script
        assert 'case "$cmd_path" in' in script
        assert "esac" in script
        assert "complete -o default -F _simbox_complete simbox" in script
        assert script.count("{") == script.count("}")
        flutter_build = script.split('"simbox dev flutter build")', 1)[1].split(";;", 1)[0]
        assert "--simulator" in flutter_build
        assert "--release" in flutter_build
        assert "--profile" in flutter_build

    def test_bash_completion_passes_bash_syntax_check(self) -> None:
        script = generate_completion(build_parser(), "bash")
        controlled_env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
        bash = _REAL_SHUTIL_WHICH("bash", path=controlled_env["PATH"])
        if bash is None:
            pytest.skip("system bash not found in /usr/bin:/bin")
        compat_probe = subprocess.run(
            [bash, "-O", "compat32", "-c", "true"],
            capture_output=True,
            env=controlled_env,
            timeout=10,
            check=False,
        )
        argv = [bash, "-O", "compat32", "-n"] if compat_probe.returncode == 0 else [bash, "-n"]
        proc = subprocess.run(
            argv,
            input=script,
            text=True,
            capture_output=True,
            env=controlled_env,
            timeout=10,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr

    def test_invalid_shell_raises_simbox_error(self) -> None:
        with pytest.raises(SimboxError, match="Unsupported shell"):
            generate_completion(build_parser(), "powershell")


class TestVersionAndStructuredExitCodes:
    def test_version_subcommand_and_flag(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert simbox.__version__ == simbox.get_version()
        assert main(["version"]) == 0
        assert capsys.readouterr().out.strip() == f"simbox {simbox.__version__}"

        with pytest.raises(SystemExit) as excinfo:
            main(["--version"])
        assert excinfo.value.code == 0
        assert capsys.readouterr().out.strip() == f"simbox {simbox.__version__}"

    def test_classify_error_exit_code(self) -> None:
        assert classify_error_exit_code(HostCheckError("host")) is ExitCode.HOST_UNREADY
        assert classify_error_exit_code(EngineInstallError("eng")) is ExitCode.MISSING_ENGINE
        assert classify_error_exit_code(IphoneBridgeError("sim")) is ExitCode.GUEST_ERROR
        assert classify_error_exit_code(SshError("ssh")) is ExitCode.GUEST_ERROR
        assert classify_error_exit_code(SimboxError("gen")) is ExitCode.GENERAL_ERROR

    def test_structured_exit_codes_opt_in_preserves_default_contract(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with patch("simbox.cli.run_doctor", side_effect=HostCheckError("missing kvm")):
            monkeypatch.delenv("SIMBOX_STRUCTURED_EXIT_CODES", raising=False)
            assert main(["doctor"]) == 1
            capsys.readouterr()

            monkeypatch.setenv("SIMBOX_STRUCTURED_EXIT_CODES", "1")
            assert main(["doctor"]) == int(ExitCode.HOST_UNREADY)
            capsys.readouterr()

        with patch("simbox.cli.get_engine_status", side_effect=EngineInstallError("no engine")):
            monkeypatch.setenv("SIMBOX_STRUCTURED_EXIT_CODES", "1")
            assert main(["engine", "status"]) == int(ExitCode.MISSING_ENGINE)
            capsys.readouterr()

    def test_host_flag_validation_conflict_guards_and_verbosity_exclusivity(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # --host "" must be rejected with SshError (exit 1).
        assert main(["iphone", "status", "ios27", "--host", "", "--json"]) == 1
        assert "cannot be empty" in capsys.readouterr().out

        # --host without --wait-ssh / --guest / --from-vm must be rejected.
        assert main(["vm", "wake", "ios27", "--host", "127.0.0.2", "--json"]) == 1
        assert "--host" in capsys.readouterr().out

        assert main(["vm", "optimize", "ios27", "--host", "127.0.0.2", "--json"]) == 1
        assert "--host" in capsys.readouterr().out

        assert (
            main(["native", "setup-xcode", "--xip", "/tmp/a.xip", "--host", "127.0.0.2", "--json"])
            == 1
        )
        assert "--host" in capsys.readouterr().out

        # -q and --debug are mutually exclusive.
        with pytest.raises(SystemExit) as excinfo:
            main(["-q", "--debug", "version"])
        assert excinfo.value.code == 2

    def test_completion_escaping_and_source_engine_compat_silence(
        self, caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import argparse

        from simbox.engine.models import EngineStatus

        # Verify fish escaping handles trailing backslashes and quotes cleanly.
        p = argparse.ArgumentParser(prog="simbox")
        sp = p.add_subparsers(dest="cmd", required=True)
        sub = sp.add_parser("demo", help="Path C:\\dir\\ and 'quotes'")
        sub.add_argument("--mode", choices=("fast", "safe"))
        fish_script = generate_completion(p, "fish")
        assert r"C:\\dir\\ and \'quotes\'" in fish_script
        zsh_script = generate_completion(p, "zsh")
        assert "'--mode') compadd -- 'fast' 'safe'" in zsh_script
        assert 'if [ "$funcstack[1]" = "_simbox" ]; then' in zsh_script
        bash_script = generate_completion(p, "bash")
        assert "if (( COMP_CWORD > 0 )); then" in bash_script

        # Source-built reims-vgpu should NOT emit false-positive release tag drift warning.
        src_status = EngineStatus(
            installed=True,
            source="source",
            tag="master",
            version=None,
            engine_root=None,
            reims_ctl=None,
            qemu_x86_64=None,
            qemu_aarch64=None,
            tools={},
            manifest_path=None,
        )
        with (
            patch("simbox.cli.get_engine_status", return_value=src_status),
            caplog.at_level(logging.WARNING, logger="simbox.compat"),
        ):
            assert main(["engine", "status", "--json"]) == 0
        capsys.readouterr()
        assert caplog.records == []

    def test_config_independent_commands_ignore_broken_config_and_kv_strips_spaces(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        bad_cfg = tmp_path / "broken.toml"
        bad_cfg.write_text('timeout = "soon"\n', encoding="utf-8")
        monkeypatch.setenv("SIMBOX_CONFIG", str(bad_cfg))

        # `profiles list` does not use config.toml and must still succeed.
        assert main(["profiles", "list", "--json"]) == 0
        assert "macos27" in capsys.readouterr().out

        # parse_kv_pairs trims spaces around KEY = VALUE.
        assert parse_kv_pairs(["X86SIM_MAX_DEVICES = 4", "FOO=bar"]) == {
            "X86SIM_MAX_DEVICES": "4",
            "FOO": "bar",
        }


@pytest.mark.parametrize(
    "command",
    [
        "engine install",
        "native setup-xcode --from-vm mac",
        "native runtime fetch 24B8117",
        "vm create mac",
        "vm bootstrap mac",
        "dev setup all",
        "dev auth",
        "dev device deploy",
        "dev ship --upload",
        "dev flutter ship --upload",
    ],
)
def test_apple_notice_precedes_dispatch(command: str, capsys: pytest.CaptureFixture[str]) -> None:
    def dispatch(*args: object) -> int:
        output = capsys.readouterr()
        assert output.out == ""
        assert "app rejection" in output.err
        assert "NOTICE.md#apple-licensing-risks" in output.err
        return 0

    with patch("simbox.cli.app._handle_command", side_effect=dispatch) as handler:
        assert main(command.split()) == 0
        handler.assert_called_once()


@pytest.mark.parametrize(
    "command", ["dev ship --json", "-q dev ship", "native status", "dev status"]
)
def test_no_apple_notice(command: str, capsys: pytest.CaptureFixture[str]) -> None:
    with patch("simbox.cli.app._handle_command", return_value=0):
        assert main(command.split()) == 0
    assert capsys.readouterr().err == ""
