"""Select the iOS target of a .NET MAUI app for x86Sim's private .NET SDK."""

from __future__ import annotations

import os
import re
import shutil
import xml.etree.ElementTree as ET
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from simbox.core.fs import read_bounded_regular_bytes
from simbox.core.subproc import c_locale_env, run_process_group_bounded
from simbox.core.validate import has_control_chars
from simbox.errors import HostCheckError, SubprocessError
from simbox.native.models import validate_path

_IOS = re.compile(r"net[0-9]+\.[0-9]+-ios(?:[0-9]+(?:\.[0-9]+){0,3})?")
_HOOK = "CustomBeforeMicrosoftCommonCrossTargetingTargets"


@dataclass(frozen=True)
class MauiProject:
    file: Path
    framework: str

    def build_environment(self, overrides: Mapping[str, str]) -> dict[str, str]:
        # MSBuild reads environment variables as properties. Never replace an existing hook.
        hook = Path(__file__).with_name("maui.targets")
        if not hook.is_file():
            raise HostCheckError("Missing packaged maui.targets", hint="Reinstall Simbox.")
        if any(k.lower() == _HOOK.lower() and v for k, v in {**os.environ, **overrides}.items()):
            raise HostCheckError(f"Conflicting MSBuild setting: {_HOOK}")
        return {
            **overrides,
            _HOOK: str(hook),
            "SimboxMauiProject": str(self.file),
            "SimboxMauiFramework": self.framework,
        }


def inspect_maui_project(project: Path | str) -> MauiProject:
    """Mirror x86Sim's directory-based project selection, refusing ambiguous projects."""
    path = validate_path(project, "MAUI project")
    try:
        directory = (path.parent if path.suffix == ".csproj" else path).resolve(strict=True)
        # x86Sim chooses these project types before .NET when dispatching by directory.
        for marker in (
            "pubspec.yaml",
            "xtool.yml",
            "project.godot",
            "ProjectSettings/ProjectVersion.txt",
            "Cargo.toml",
            "src-tauri/Cargo.toml",
            "Project.swift",
            "project.yml",
            "MODULE.bazel",
            "WORKSPACE.bazel",
            "Cartfile",
        ):
            if (directory / marker).is_file():
                raise HostCheckError(f"Ambiguous MAUI project directory containing {marker}")
        files: list[Path] = []
        for count, entry in enumerate(directory.iterdir()):
            if count >= 4096:
                raise HostCheckError("Too many entries in the MAUI project directory")
            if entry.suffix == ".csproj":
                files.append(entry)
        if len(files) != 1 or (path.suffix == ".csproj" and files[0].name != path.name):
            raise HostCheckError(
                "Expected exactly one .csproj in the MAUI app directory",
                hint="Pass the app folder containing its .csproj, not the solution root.",
            )
        file = validate_path(files[0], "MAUI project")
        text = read_bounded_regular_bytes(file, 1024 * 1024).decode("utf-8-sig")
        if "<!DOCTYPE" in text or "\x00" in text:
            raise HostCheckError("Unsupported MAUI project XML")
        root = ET.fromstring(text)  # noqa: S314 - bounded UTF-8 input without DTDs
    except (OSError, RuntimeError, UnicodeError, ET.ParseError, ValueError) as exc:
        raise HostCheckError(f"Cannot read MAUI project {path}: {exc}") from exc

    groups = [group for group in root.findall("PropertyGroup") if "Condition" not in group.attrib]
    if root.tag != "Project" or not any(
        (group.findtext("UseMaui") or "").strip().lower() == "true" for group in groups
    ):
        raise HostCheckError(f"{file.name} must declare <UseMaui>true</UseMaui>")
    frameworks = {
        value.strip()
        for group in groups
        for item in group
        if item.tag in {"TargetFramework", "TargetFrameworks"} and not item.attrib
        for value in (item.text or "").split(";")
        if _IOS.fullmatch(value.strip())
    }
    if len(frameworks) != 1:
        raise HostCheckError(
            f"{file.name} must declare one explicit iOS target framework",
            hint="Include e.g. net10.0-ios in TargetFramework or TargetFrameworks.",
        )
    return MauiProject(file, frameworks.pop())


def managed_sdk(env: Mapping[str, str]) -> Path:
    """Use the same SDK as x86sim dev setup dotnet, never a system dotnet."""
    data = env.get("XDG_DATA_HOME") or str(Path(env.get("HOME", "")) / ".local/share")
    if not Path(data).is_absolute() or has_control_chars(data):
        raise HostCheckError("Expected an absolute XDG_DATA_HOME or HOME for .NET setup")
    return Path(data) / "omarchy-apple-dev/dotnet/sdk"


def install_maui_workload(sdk: Path, env: Mapping[str, str], timeout: float) -> str:
    dotnet = shutil.which(str(sdk / "dotnet"))
    if not dotnet:
        raise HostCheckError(
            f"Missing x86Sim-managed dotnet under {sdk}",
            hint="Check 'simbox dev setup dotnet' and the installed x86Sim version.",
        )
    if timeout <= 0:
        raise SubprocessError("MAUI setup timed out before workload installation")
    cmd = [dotnet, "workload", "install", "maui-ios", "--skip-manifest-update"]
    code, out, err, _, _ = run_process_group_bounded(
        cmd,
        cwd=sdk,
        env=c_locale_env(env, extra={"DOTNET_ROOT": str(sdk), "DOTNET_CLI_TELEMETRY_OPTOUT": "1"}),
        timeout_seconds=timeout,
        max_stream_bytes=64 * 1024,
        keep_tail=True,
    )
    if code:
        raise SubprocessError(
            f"Installing maui-ios failed (exit {code}): {(err or out).strip()[-2000:]}",
            cmd=cmd,
            returncode=code,
        )
    return out.strip()
