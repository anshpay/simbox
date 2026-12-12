from __future__ import annotations

import json
import pwd
from pathlib import Path

import pytest

from simbox.cli import main
from simbox.errors import SimboxError
from simbox.paths import (
    SIMBOX_HOME_ENV,
    XDG_CONFIG_HOME_ENV,
    XDG_DATA_HOME_ENV,
    SimboxPaths,
    find_x86sim_binary,
    xdg_config_home,
)


def _missing_user(_name: str) -> pwd.struct_passwd:
    raise KeyError("no such user")


def _missing_uid(_uid: int) -> pwd.struct_passwd:
    raise KeyError("no such uid")


class TestSimboxHomeResolution:
    def test_unexpandable_simbox_home_override_raises_structured_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(pwd, "getpwnam", _missing_user)
        monkeypatch.setenv(SIMBOX_HOME_ENV, "~user/simbox")

        with pytest.raises(SimboxError, match=SIMBOX_HOME_ENV) as exc_info:
            SimboxPaths()

        assert exc_info.value.hint
        assert "control characters" in exc_info.value.hint

    def test_unexpandable_explicit_resolve_and_constructor_raise_structured_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(pwd, "getpwnam", _missing_user)

        with pytest.raises(SimboxError, match=SIMBOX_HOME_ENV) as resolve_exc:
            SimboxPaths.resolve("~user/simbox")
        assert resolve_exc.value.hint

        with pytest.raises(SimboxError, match=SIMBOX_HOME_ENV) as ctor_exc:
            SimboxPaths(Path("~user/simbox"))
        assert ctor_exc.value.hint

    def test_tilde_simbox_home_override_expands_against_home(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv(SIMBOX_HOME_ENV, "~/custom-simbox")

        assert SimboxPaths().home == tmp_path / "custom-simbox"

    @pytest.mark.parametrize(
        "bad_value",
        [
            "/tmp/bad\nhome",
            "/tmp/bad\rhome",
            "\n/tmp/simbox",
            "/tmp/simbox\r",
            "/tmp/bad\x1bhome",
            "/tmp/bad\x7fhome",
            "\t\n",
            "\t",
        ],
    )
    def test_control_chars_in_simbox_home_env_raise_structured_error(
        self, monkeypatch: pytest.MonkeyPatch, bad_value: str
    ) -> None:
        monkeypatch.setenv(SIMBOX_HOME_ENV, bad_value)

        with pytest.raises(SimboxError, match="control characters") as exc_info:
            SimboxPaths()

        assert exc_info.value.hint

    @pytest.mark.parametrize("blank_value", ["", "   "])
    def test_blank_simbox_home_env_falls_back_to_xdg_data_home(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, blank_value: str
    ) -> None:
        xdg_root = tmp_path / "xdg-data"
        monkeypatch.setenv(XDG_DATA_HOME_ENV, str(xdg_root))
        monkeypatch.setenv(SIMBOX_HOME_ENV, blank_value)

        assert SimboxPaths().home == xdg_root / "simbox"

    def test_empty_and_whitespace_explicit_paths_raise_structured_error(self) -> None:
        for bad_explicit in ("", "   "):
            with pytest.raises(SimboxError, match="must not be empty") as resolve_exc:
                SimboxPaths.resolve(bad_explicit)
            assert resolve_exc.value.hint

            with pytest.raises(SimboxError, match="must not be empty") as ctor_exc:
                SimboxPaths(bad_explicit)  # type: ignore[arg-type]
            assert ctor_exc.value.hint

        with pytest.raises(SimboxError, match="must not be empty") as ws_path_exc:
            SimboxPaths(Path("   "))
        assert ws_path_exc.value.hint

    @pytest.mark.parametrize(
        "bad_xdg",
        [
            "\n/tmp/xdg",
            "/tmp/xdg\r",
            "/tmp/bad\nxdg",
            "\t\n",
        ],
    )
    def test_control_chars_in_xdg_data_home_raise_structured_error(
        self, monkeypatch: pytest.MonkeyPatch, bad_xdg: str
    ) -> None:
        monkeypatch.delenv(SIMBOX_HOME_ENV, raising=False)
        monkeypatch.setenv(XDG_DATA_HOME_ENV, bad_xdg)

        with pytest.raises(SimboxError, match=XDG_DATA_HOME_ENV) as exc_info:
            SimboxPaths()

        assert exc_info.value.hint
        assert XDG_DATA_HOME_ENV in exc_info.value.hint

    def test_control_chars_in_xdg_config_home_raise_value_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("simbox.paths.os.environ", {XDG_CONFIG_HOME_ENV: "/tmp/bad\x00config"})

        with pytest.raises(ValueError, match="control characters"):
            xdg_config_home()

    def test_relative_xdg_data_home_falls_back_to_home_local_share(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.delenv(SIMBOX_HOME_ENV, raising=False)
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv(XDG_DATA_HOME_ENV, "relative/xdg")

        assert SimboxPaths().home == tmp_path / ".local" / "share" / "simbox"

    def test_find_x86sim_binary_handles_control_chars_in_xdg_data_home(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(
            "simbox.paths.os.environ",
            {XDG_DATA_HOME_ENV: "/tmp/bad\x00xdg"},
        )
        monkeypatch.setattr("simbox.paths.shutil.which", lambda _name: None)

        assert find_x86sim_binary(SimboxPaths(tmp_path / "simbox")) is None

    def test_tilde_home_env_is_not_reexpanded_against_passwd(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv(SIMBOX_HOME_ENV, raising=False)
        monkeypatch.delenv(XDG_DATA_HOME_ENV, raising=False)
        monkeypatch.setenv("HOME", "~root")

        with pytest.raises(SimboxError, match="HOME") as exc_info:
            SimboxPaths()

        assert exc_info.value.hint

    def test_relative_dot_tilde_home_never_reexpands_against_passwd(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv(XDG_DATA_HOME_ENV, raising=False)
        monkeypatch.setenv("HOME", "./~root")
        monkeypatch.setenv(SIMBOX_HOME_ENV, "~/simbox")

        with pytest.raises(SimboxError, match=SIMBOX_HOME_ENV):
            SimboxPaths()
        with pytest.raises(SimboxError, match=SIMBOX_HOME_ENV):
            SimboxPaths.resolve("~/simbox")
        with pytest.raises(SimboxError, match=SIMBOX_HOME_ENV):
            SimboxPaths(Path("~/simbox"))

        monkeypatch.setenv("HOME", ".")
        monkeypatch.setenv(SIMBOX_HOME_ENV, "~/~root/simbox")
        with pytest.raises(SimboxError, match=SIMBOX_HOME_ENV):
            SimboxPaths()
        with pytest.raises(SimboxError, match=SIMBOX_HOME_ENV):
            SimboxPaths.resolve("~/~root/simbox")

    def test_nul_byte_in_simbox_home_env_raises_structured_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("simbox.paths.os.environ", {SIMBOX_HOME_ENV: "/tmp/bad\x00home"})

        with pytest.raises(SimboxError, match="control characters") as exc_info:
            SimboxPaths()

        assert exc_info.value.hint

    def test_control_chars_injected_via_home_expansion_raise_structured_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("HOME", "/tmp/bad\nhome")
        monkeypatch.setenv(SIMBOX_HOME_ENV, "~/simbox")

        with pytest.raises(SimboxError, match="control characters") as exc_info:
            SimboxPaths()

        assert exc_info.value.hint

    def test_resolve_and_constructor_reject_nul_and_control_chars(self) -> None:
        with pytest.raises(SimboxError, match="control characters") as resolve_exc:
            SimboxPaths.resolve("/tmp/bad\x00home")
        assert resolve_exc.value.hint

        with pytest.raises(SimboxError, match="control characters") as ctor_exc:
            SimboxPaths(Path("/tmp/bad\x00home"))
        assert ctor_exc.value.hint

    def test_xdg_data_home_failure_raises_structured_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv(SIMBOX_HOME_ENV, raising=False)
        monkeypatch.delenv(XDG_DATA_HOME_ENV, raising=False)
        monkeypatch.delenv("HOME", raising=False)
        monkeypatch.setattr(pwd, "getpwuid", _missing_uid)

        with pytest.raises(SimboxError, match=SIMBOX_HOME_ENV) as exc_info:
            SimboxPaths()

        assert exc_info.value.hint

    def test_relative_and_quoted_paths_remain_allowed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert SimboxPaths(Path("rel-work")).home == Path("rel-work")

        monkeypatch.setenv(SIMBOX_HOME_ENV, '/tmp/bad"simbox')
        assert SimboxPaths().home == Path('/tmp/bad"simbox')

    def test_cli_json_emits_structured_error_without_traceback(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(pwd, "getpwnam", _missing_user)
        monkeypatch.setenv(SIMBOX_HOME_ENV, "~user/simbox")

        rc = main(["doctor", "--json"])
        captured = capsys.readouterr()

        assert rc == 1
        assert captured.err == ""
        payload = json.loads(captured.out)
        assert payload["ok"] is False
        assert payload["type"] == "SimboxError"
        assert SIMBOX_HOME_ENV in payload["error"]
        assert payload["hint"]
