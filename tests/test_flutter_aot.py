"""Run the real Simbox build adapter with an isolated x86Sim/Flutter toolchain."""

from __future__ import annotations

import json
import struct
from pathlib import Path
from unittest.mock import patch

import pytest

from simbox.cli import main
from simbox.errors import HostCheckError, SubprocessError
from simbox.paths import SimboxPaths
from simbox.turbo import NativeTurboClient


def _image(tag: bytes, *, platform: int = 7, executable: bool = False) -> bytes:
    header = struct.pack("<8I", 0xFEEDFACF, 0x100000C, 0, 2 if executable else 6, 2, 48, 0, 0)
    version = struct.pack("<6I", 0x32, 24, platform, 0, 0, 0)
    return header + version + struct.pack("<II16s", 0x1B, 24, tag)


def _script(path: Path, body: str) -> None:
    path.write_text("#!/bin/sh\nset -eu\n" + body)
    path.chmod(0o700)


@pytest.fixture
def tools(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> NativeTurboClient:
    engine = tmp_path / "engine"
    (engine / "Flutter.framework").mkdir(parents=True)
    (engine / "Flutter.framework/Flutter").write_bytes(_image(b"aot"))
    (engine / "args.gn").write_text('flutter_runtime_mode = "release"')
    project = tmp_path / "Test App"
    project.mkdir()
    (project / "pubspec.yaml").touch()
    (project / "main").write_bytes(_image(b"runner", executable=True))
    (project / "linked").write_bytes(_image(b"app") + b"_kDartSnapshotText\0_kDartSnapshotData\0")
    _script(
        tmp_path / "x86sim",
        """
test "$1 $2 $3 $4 $5" = 'dev flutter build --simulator --'
cd "$6"
printf '%s\\n' "$@" > argv
"$FLUTTER" pub get
out="$PWD/build/ios-linux-sim"
mkdir -p "$out/assemble" "$out/Runner.app/Frameworks"
"$FLUTTER" assemble "--output=$out/assemble" -dBuildMode=debug -dTrackWidgetCreation=true \\
   -dTargetPlatform=ios -dIosArchs=arm64 -dTargetFile=lib/main.dart \\
   --DartDefines=Rk9PPWJhcg== debug_ios_bundle_flutter_assets
cp -R "$out/assemble/"*.framework "$out/Runner.app/Frameworks/"
cp main "$out/Runner.app/Runner"
""",
    )
    _script(
        tmp_path / "flutter",
        """
if test "$1" = pub; then exit 0; fi
printf '%s\\n' "$@" > assemble-args
dest="${2#--output=}"
mkdir -p "$dest/App.framework/flutter_assets" "$dest/Flutter.framework"
key=0123456789abcdef0123456789abcdef
echo "$key" > "$dest/.last_build_id"
mkdir -p ".dart_tool/flutter_build/$key"
echo kernel > ".dart_tool/flutter_build/$key/app.dill"
""",
    )
    _script(
        engine / "gen_snapshot_arm64",
        """
test "$2" = "--snapshot_kind=app-aot-assembly"
test "$(cat "$4")" = kernel
echo assembly > "${3#--assembly=}"
""",
    )
    _script(
        tmp_path / "xcrun",
        """
test "$1 $2 $3 $4 $5" = "--sdk iphonesimulator clang -arch arm64"
test "$(cat "${10}")" = assembly
cp linked "${12}"
""",
    )
    monkeypatch.chdir(project)
    monkeypatch.delenv("SIMBOX_FLUTTER_ENGINE", raising=False)
    return NativeTurboClient(
        binary_path=tmp_path / "x86sim",
        paths=SimboxPaths(home=tmp_path / "simbox"),
        env_overrides={"PATH": f"{tmp_path}:/usr/bin:/bin", "FLUTTER": str(tmp_path / "flutter")},
    )


@pytest.mark.parametrize("mode", ["release", "profile"])
def test_end_to_end_adapter(
    tmp_path: Path, tools: NativeTurboClient, mode: str, capsys: pytest.CaptureFixture[str]
) -> None:
    engine = tmp_path / "engine"
    (engine / "args.gn").write_text(f'flutter_runtime_mode = "{mode}"')
    args = [
        "dev",
        "flutter",
        "build",
        str(Path.cwd()),
        "--simulator",
        f"--{mode}",
        "--engine-dir",
        str(engine),
        "--define",
        "FOO=bar",
        "--json",
    ]
    with patch("simbox.cli.NativeTurboClient", return_value=tools):
        assert main(args) == 0, capsys.readouterr()
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] and f"Dart {mode} AOT" in result["output"]
    assert Path("argv").read_text().splitlines()[-2:] == [str(Path.cwd()), "FOO=bar"]
    options = Path("assemble-args").read_text().splitlines()
    assert f"-dBuildMode={mode}" in options and "-dBuildMode=debug" not in options
    assert "-dTrackWidgetCreation=false" in options and "--DartDefines=Rk9PPWJhcg==" in options
    frameworks = Path("build/ios-linux-sim/Runner.app/Frameworks")
    assert (frameworks / "Flutter.framework/Flutter").read_bytes() == _image(b"aot")
    assert (frameworks / "App.framework/App").read_bytes() == Path("linked").read_bytes()
    assert not list((tmp_path / "simbox").iterdir())


def test_preflight_refuses_device_jit_or_missing_engine(
    tmp_path: Path, tools: NativeTurboClient
) -> None:
    engine = tmp_path / "engine"
    with pytest.raises(HostCheckError, match="custom"):
        tools.dev_flutter_build(simulator=True, mode="release")
    with pytest.raises(HostCheckError, match="profile"):
        tools.dev_flutter_build(simulator=True, mode="profile", engine_dir=engine)
    (engine / "Flutter.framework/Flutter").write_bytes(_image(b"device", platform=2))
    with pytest.raises(HostCheckError, match="Mach-O"):
        tools.dev_flutter_build(simulator=True, mode="release", engine_dir=engine)
    with pytest.raises(HostCheckError, match="--simulator"):
        tools.dev_flutter_build(mode="release")
    with pytest.raises(HostCheckError, match="--engine-dir"):
        tools.dev_flutter_build(simulator=True, engine_dir=engine)
    assert not Path("argv").exists()


def test_failed_compiler_never_reports_debug_success(
    tmp_path: Path, tools: NativeTurboClient
) -> None:
    engine = tmp_path / "engine"
    _script(engine / "gen_snapshot_arm64", "exit 3")
    with pytest.raises(SubprocessError):
        tools.dev_flutter_build(simulator=True, mode="release", engine_dir=engine)
    assert not list((tmp_path / "simbox").iterdir())


def test_rejects_stub_framework(tmp_path: Path, tools: NativeTurboClient) -> None:
    Path("linked").write_bytes(_image(b"stub"))
    with pytest.raises(HostCheckError, match="no Dart AOT"):
        tools.dev_flutter_build(simulator=True, mode="release", engine_dir=tmp_path / "engine")


def test_stale_bundle_cannot_prove_success(
    tmp_path: Path, tools: NativeTurboClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SIMBOX_FLUTTER_ENGINE", str(tmp_path / "engine"))
    tools.dev_flutter_build(simulator=True, mode="release")
    _script(tmp_path / "x86sim", "exit 0")
    with pytest.raises(HostCheckError, match="did not complete"):
        tools.dev_flutter_build(simulator=True, mode="release")


def test_no_compiler_or_unsafe_output_fails_before_build(
    tmp_path: Path, tools: NativeTurboClient
) -> None:
    engine = tmp_path / "engine"
    Path("build").symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(HostCheckError, match="symlinked"):
        tools.dev_flutter_build(simulator=True, mode="release", engine_dir=engine)
    (engine / "gen_snapshot_arm64").unlink()
    with pytest.raises(HostCheckError, match="gen_snapshot"):
        tools.dev_flutter_build(simulator=True, mode="release", engine_dir=engine)
    assert not Path("argv").exists()


@pytest.mark.parametrize("failure", ["jit", "swap"])
def test_wrong_output_rejected_after_signing(
    tmp_path: Path, tools: NativeTurboClient, failure: str
) -> None:
    exe = tmp_path / "x86sim"
    extra = (
        'touch "$out/Runner.app/Frameworks/App.framework/flutter_assets/kernel_blob.bin"'
        if failure == "jit"
        else 'cp linked "$out/Runner.app/Frameworks/Flutter.framework/Flutter"'
    )
    exe.write_text(exe.read_text() + extra)
    with pytest.raises(HostCheckError, match=r"JIT|Wrong simulator framework"):
        tools.dev_flutter_build(simulator=True, mode="release", engine_dir=tmp_path / "engine")
