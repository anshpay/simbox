"""Exercise the MAUI CLI with local stand-ins for x86Sim and its private SDK."""

from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from simbox.cli import main
from simbox.errors import HostCheckError, SubprocessError
from simbox.turbo import NativeTurboClient
from simbox.turbo.maui import inspect_maui_project

_APP = """<Project Sdk="Microsoft.NET.Sdk">
<PropertyGroup>
  <TargetFrameworks>net10.0-android;net10.0-ios;net10.0-maccatalyst</TargetFrameworks>
  <TargetFrameworks Condition="IsWindows">$(TargetFrameworks);net10.0-windows</TargetFrameworks>
  <UseMaui>true</UseMaui>
</PropertyGroup>
</Project>"""


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "Café App"
    directory.mkdir()
    project = directory / "Demo.csproj"
    project.write_text(_APP)
    monkeypatch.delenv("CustomBeforeMicrosoftCommonCrossTargetingTargets", raising=False)
    monkeypatch.delenv("SIMBOX_DEVICE", raising=False)
    return project


def _tool(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nset -eu\n" + body + "\n")
    path.chmod(0o700)
    return path


@pytest.mark.parametrize(
    ("action", "options", "expected"),
    [
        ("build", ["--release"], ["--platform", "ios", "--release"]),
        (
            "run",
            ["--device", "phone", "--start", "--release"],
            ["--phone", "phone", "--start", "--release"],
        ),
        ("test", ["--device", "phone", "--start"], ["--phone", "phone", "--start"]),
    ],
)
def test_cli_scopes_ios_to_maui_app(
    project: Path,
    action: str,
    options: list[str],
    expected: list[str],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    exe = _tool(
        project.parent / "x86sim",
        """test -f "$CustomBeforeMicrosoftCommonCrossTargetingTargets"
        printf '%s\\n' "$SimboxMauiProject" "$SimboxMauiFramework" "$@"
        """,
    )
    monkeypatch.chdir(project.parent)
    path = {"build": [], "run": [str(project)], "test": [str(project.parent)]}[action]
    with patch("simbox.cli.NativeTurboClient", return_value=NativeTurboClient(binary_path=exe)):
        assert main(["dev", "maui", action, *path, *options, "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] and result["action"] == action
    assert result["output"].splitlines() == [
        str(project),
        "net10.0-ios",
        "dev",
        action,
        str(project.parent),
        *expected,
    ]
    assert "CustomBeforeMicrosoftCommonCrossTargetingTargets" not in os.environ
    assert project.read_text() == _APP


def test_cli_propagates_failed_smoke(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    exe = _tool(project.parent / "x86sim", "echo 'app quit' >&2\nexit 1")
    with patch("simbox.cli.NativeTurboClient", return_value=NativeTurboClient(binary_path=exe)):
        assert main(["dev", "maui", "test", str(project), "--json"]) == 1
    assert json.loads(capsys.readouterr().out) == {
        "ok": False,
        "action": "test",
        "output": "app quit",
    }


def test_single_target_and_conflicting_hook(project: Path) -> None:
    project.write_text(
        "<Project><PropertyGroup><TargetFramework>net9.0-ios18.0</TargetFramework>"
        "<UseMaui>True</UseMaui></PropertyGroup></Project>"
    )
    app = inspect_maui_project(project)
    assert app.framework == "net9.0-ios18.0"
    with pytest.raises(HostCheckError, match="Conflicting"):
        app.build_environment({"CustomBeforeMicrosoftCommonCrossTargetingTargets": "other.targets"})


@pytest.mark.parametrize(
    "contents",
    [
        _APP.replace("true", "false"),
        _APP.replace("net10.0-ios", "net10.0"),
        _APP.replace("net10.0-ios", "net10.0-ios;net9.0-ios"),
        _APP.replace("net10.0-ios", "net10.0-iosX"),
        "<Project>",
        "<!DOCTYPE x>" + _APP,
        "x" * (1024**2 + 1),
    ],
    ids=["not-maui", "android", "ambiguous", "invalid-tfm", "xml", "doctype", "size"],
)
def test_invalid_projects_fail_before_dispatch(project: Path, contents: str) -> None:
    project.write_text(contents)
    with pytest.raises(HostCheckError, match=r"MAUI|Demo\.csproj"):
        NativeTurboClient(binary_path="/missing").dev_maui("build", project)


def test_competing_project_type_is_rejected(project: Path) -> None:
    (project.parent / "pubspec.yaml").touch()
    with pytest.raises(HostCheckError, match="pubspec"):
        inspect_maui_project(project)


def test_directory_dispatch_is_unambiguous(project: Path) -> None:
    extra = project.with_name("Other.csproj")
    extra.symlink_to(project)
    with pytest.raises(HostCheckError, match="exactly one"):
        inspect_maui_project(project)
    project.unlink()
    with pytest.raises(HostCheckError, match="Cannot read"):
        inspect_maui_project(extra)


def test_setup_installs_only_in_managed_sdk(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("simbox.turbo.dev.ensure_free_disk_space", lambda path, size: None)
    exe = _tool(tmp_path / "x86sim", 'echo "$@"')
    data = tmp_path / "data"
    client = NativeTurboClient(binary_path=exe, env_overrides={"XDG_DATA_HOME": str(data)})
    with pytest.raises(HostCheckError, match="managed dotnet"):
        client.dev_maui_setup()
    sdk = data / "omarchy-apple-dev/dotnet/sdk"
    dotnet = _tool(sdk / "dotnet", 'echo "$DOTNET_ROOT"\necho "$@"')
    with (
        patch("simbox.cli.NativeTurboClient", return_value=client),
        patch("shutil.which", return_value=str(dotnet)),
    ):
        assert main(["dev", "maui", "setup", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["output"].splitlines() == [
        "dev setup dotnet",
        str(sdk),
        "workload install maui-ios --skip-manifest-update",
    ]
    _tool(dotnet, "echo 'workload failed' >&2\nexit 7")
    with (
        patch("shutil.which", return_value=str(dotnet)),
        pytest.raises(SubprocessError, match="workload failed"),
    ):
        client.dev_maui_setup()
    with pytest.raises(HostCheckError, match="timeout"):
        client.dev_maui_setup(timeout=float("nan"))
