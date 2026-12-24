"""Dart AOT compilation inside x86Sim's simulator SDK and signing pipeline."""

from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from pathlib import Path

from simbox.core.fs import atomic_write_bytes, read_bounded_regular_bytes
from simbox.errors import HostCheckError, SimboxError
from simbox.native.models import run_x86sim, validate_path, validate_timeout
from simbox.turbo.macho import parse_macho_uuids

_ENGINE = Path("Flutter.framework/Flutter")
_APP = Path("App.framework/App")
_ASSETS = Path("App.framework/flutter_assets")
_MAX_BINARY = 256 * 1024 * 1024
_JIT_FILES = ("kernel_blob.bin", "vm_snapshot_data", "isolate_snapshot_data")


def _simulator_image(path: Path, *, executable: bool = False) -> bytes:
    """Require a thin arm64 Mach-O with LC_BUILD_VERSION for iOS Simulator."""
    data = read_bounded_regular_bytes(path, _MAX_BINARY)
    invalid = HostCheckError(f"Expected a thin arm64 iOS Simulator Mach-O at {path}")
    if len(data) < 32:
        raise invalid
    magic, cpu, _, kind, count, size = struct.unpack_from("<6I", data)
    if (magic, cpu, kind) != (0xFEEDFACF, 0x100000C, 2 if executable else 6):
        raise invalid
    offset = 32
    end = offset + size
    if count > 1024 or end > len(data):
        raise invalid
    platforms: list[int] = []
    for _ in range(count):
        if offset + 8 > end:
            raise invalid
        cmd, length = struct.unpack_from("<II", data, offset)
        if length < 8 or length % 8 or offset + length > end:
            raise invalid
        if cmd == 0x32:  # LC_BUILD_VERSION
            if length < 24:
                raise invalid
            platforms.append(struct.unpack_from("<I", data, offset + 8)[0])
        offset += length
    if offset != end or platforms != [7]:  # PLATFORM_IOSSIMULATOR
        raise invalid
    return data


def _check_engine(engine: Path, mode: str) -> None:
    settings = read_bounded_regular_bytes(engine / "args.gn", 128 * 1024).decode()
    modes = re.findall(r'(?m)^[ \t]*flutter_runtime_mode[ \t]*=[ \t]*"([^"\n]+)"', settings)
    if modes != [mode]:
        raise HostCheckError(f"Expected a {mode} Flutter engine build in {engine}")
    _simulator_image(engine / _ENGINE)


def _run(cmd: list[str]) -> None:
    # Inherit the outer x86Sim process group, deadline and build log.
    remaining = float(os.environ["SIMBOX_AOT_DEADLINE"]) - time.monotonic()
    if remaining <= 0:
        raise HostCheckError("Flutter AOT build timed out")
    try:
        subprocess.run(cmd, check=True, timeout=remaining)
    except subprocess.CalledProcessError as exc:
        # Never include the encoded Dart defines in the compiler diagnostic.
        raise HostCheckError(f"{cmd[0]} failed with exit code {exc.returncode}") from exc
    except subprocess.TimeoutExpired as exc:
        raise HostCheckError(f"{cmd[0]} timed out") from exc


def assemble(args: list[str]) -> None:
    """Run as x86Sim's FLUTTER executable, before Swift link and ad-hoc signing."""
    flutter = os.environ["SIMBOX_AOT_FLUTTER"]
    os.environ["FLUTTER"] = flutter
    if args == ["pub", "get"]:
        _run([flutter, *args])
        return
    mode = os.environ["SIMBOX_AOT_MODE"]
    project = Path.cwd()
    output = project / "build/ios-linux-sim/assemble"
    if (
        args[:1] != ["assemble"]
        or args[-1] != "debug_ios_bundle_flutter_assets"
        or [arg for arg in args if arg.startswith("-dBuildMode=")] != ["-dBuildMode=debug"]
        or "-dIosArchs=arm64" not in args
        or "-dTargetPlatform=ios" not in args
        or f"--output={output}" not in args
        or output.resolve() != output
    ):
        raise HostCheckError("Unexpected x86Sim Flutter simulator assemble invocation")
    # The simulator target supplies assets, plugin registration and framework layout.
    # BuildMode controls the kernel compiler and asset hooks independently of that target.
    options = {
        "-dBuildMode=debug": f"-dBuildMode={mode}",
        "-dTrackWidgetCreation=true": "-dTrackWidgetCreation=false",
    }
    _run([flutter, *(options.get(arg, arg) for arg in args)])
    build_id = read_bounded_regular_bytes(output / ".last_build_id", 64).decode().strip()
    if not re.fullmatch("[0-9a-f]{32}", build_id):
        raise HostCheckError("Invalid Flutter assemble build ID")
    kernel = project / ".dart_tool/flutter_build" / build_id / "app.dill"
    if not kernel.is_file() or kernel.resolve() != kernel:
        raise HostCheckError("Missing Flutter AOT kernel")
    stage = Path(os.environ["SIMBOX_AOT_STAGE"])
    assembly = stage / "app.s"
    _run(
        [
            os.environ["SIMBOX_AOT_SNAPSHOT"],
            "--deterministic",
            "--snapshot_kind=app-aot-assembly",
            f"--assembly={assembly}",
            str(kernel),
        ]
    )
    xcrun = shutil.which("xcrun")
    if not xcrun:
        raise HostCheckError("Missing x86Sim xcrun shim")
    linked = stage / "App"
    _run(
        [
            xcrun,
            "--sdk",
            "iphonesimulator",
            "clang",
            "-arch",
            "arm64",
            "-miphonesimulator-version-min=13.0",
            "-dynamiclib",
            "-install_name",
            "@rpath/App.framework/App",
            str(assembly),
            "-o",
            str(linked),
        ]
    )
    for rel in (_APP, _ENGINE):
        if (output / rel).resolve() != output / rel:
            raise HostCheckError(f"Unsafe Flutter framework destination: {rel}")
    if any(os.path.lexists(output / _ASSETS / name) for name in _JIT_FILES):
        raise HostCheckError("Flutter produced JIT assets during an AOT build")
    atomic_write_bytes(output / _APP, _simulator_image(linked), mode=0o755)
    engine = Path(os.environ["SIMBOX_AOT_ENGINE"])
    atomic_write_bytes(output / _ENGINE, _simulator_image(engine / _ENGINE), mode=0o755)
    atomic_write_bytes(stage / "assembled", mode.encode())


# A private FLUTTER launcher lets x86Sim supply the actual SDK, plugin configuration,
# target and Dart defines. Keep paths out of the script and the project off sys.path.
_LAUNCHER = b"""#!/bin/sh
exec "$SIMBOX_AOT_PYTHON" -I -c '
import os, sys
sys.path.insert(0, os.environ["SIMBOX_AOT_PACKAGE"])
from simbox.turbo.flutter_aot import main
main()
' "$@"
"""


def main() -> None:
    try:
        assemble(sys.argv[1:])
    except (SimboxError, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        sys.exit(f"Flutter AOT assembly failed: {exc}")


def _compiler(env: Mapping[str, str], engine: Path, mode: str) -> tuple[Path, Path]:
    binary = env.get("FLUTTER") or shutil.which("flutter", path=env.get("PATH", os.defpath))
    if not binary:
        raise HostCheckError("Set FLUTTER to the matching Flutter SDK's bin/flutter")
    flutter = validate_path(binary, "Flutter executable").resolve(strict=True)
    if not flutter.is_file() or not os.access(flutter, os.X_OK):
        raise HostCheckError(f"Flutter is not executable: {flutter}")
    snapshot = engine / "gen_snapshot_arm64"
    if not os.path.lexists(snapshot):
        snapshot = flutter.parent / f"cache/artifacts/engine/ios-{mode}/gen_snapshot_arm64"
    if not snapshot.is_file() or not os.access(snapshot, os.X_OK):
        raise HostCheckError(
            f"Missing {mode} gen_snapshot_arm64 for Linux",
            hint="Supply the matching Linux-hosted iOS compiler in --engine-dir.",
        )
    with snapshot.open("rb") as handle:
        if not handle.read(4).startswith((b"\x7fELF", b"#!")):
            raise HostCheckError(f"Expected a Linux gen_snapshot_arm64 at {snapshot}")
    return flutter, snapshot


def _verify_bundle(bundle: Path, stage: Path, engine: Path) -> None:
    frameworks = bundle / "Frameworks"
    if bundle.resolve() != bundle or not (stage / "assembled").is_file():
        raise HostCheckError("x86Sim did not complete the simulator AOT build")
    _simulator_image(bundle / "Runner", executable=True)
    for rel, source in ((_ENGINE, engine / _ENGINE), (_APP, stage / "App")):
        target = frameworks / rel
        if target.resolve() != target:
            raise HostCheckError(f"Unexpected symlink in Flutter bundle: {target}")
        image = _simulator_image(target)
        # Ad-hoc signing changes the bytes, but preserves the linker UUID.
        _, expected = parse_macho_uuids(source)
        if not expected or parse_macho_uuids(target)[1] != expected:
            raise HostCheckError(f"Wrong simulator framework in Runner.app: {rel}")
        if rel == _APP and not (
            (b"_kDartSnapshotText" in image and b"_kDartSnapshotData" in image)
            or (
                b"_kDartIsolateSnapshotInstructions" in image
                and b"_kDartIsolateSnapshotData" in image
            )
        ):
            raise HostCheckError("App.framework has no Dart AOT instructions")
    if any(os.path.lexists(frameworks / _ASSETS / name) for name in _JIT_FILES):
        raise HostCheckError("Unexpected JIT assets in AOT Runner.app")


def build_flutter_aot(
    binary: Path,
    defines: Sequence[str],
    project: Path,
    *,
    mode: str,
    engine_dir: Path | str | None,
    home: Path,
    overrides: Mapping[str, str],
    timeout: float,
) -> str:
    """Run the simulator builder with a mode-specific, user-supplied Flutter engine."""
    deadline = time.monotonic() + validate_timeout(timeout)
    if mode not in ("release", "profile"):
        raise HostCheckError("Expected release or profile for a Flutter AOT build")
    env = {**os.environ, **overrides}
    raw = engine_dir if engine_dir is not None else env.get("SIMBOX_FLUTTER_ENGINE")
    if not raw:
        raise HostCheckError(
            f"--{mode} needs a custom arm64 iOS Simulator Flutter engine",
            hint="Pass the GN output to --engine-dir. Stock simulator engines are JIT only.",
        )
    try:
        engine = validate_path(raw, "Flutter engine directory").resolve(strict=True)
        _check_engine(engine, mode)
        flutter, snapshot = _compiler(env, engine, mode)
        project = project.resolve(strict=True)
        output = project / "build/ios-linux-sim"
        if not (project / "pubspec.yaml").is_file() or "=" in str(project):
            raise HostCheckError("Expected a Flutter project directory without '=' in its path")
        if output.resolve() != output:
            raise HostCheckError("Refusing a symlinked simulator build directory")
        home = home.absolute()
        home.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=home, prefix="flutter-") as temp:
            stage = Path(temp)
            launcher = stage / "bin/flutter"
            atomic_write_bytes(launcher, _LAUNCHER, mode=0o700)
            # x86Sim infers FLUTTER_ROOT from our launcher for Runner script phases.
            for name in ("packages", "bin/cache", "bin/internal", "bin/dart"):
                source = flutter.parent.parent / name
                if source.exists():
                    (stage / name).symlink_to(source)
            child = {
                **overrides,
                "FLUTTER": str(launcher),
                "SIMBOX_AOT_MODE": mode,
                "SIMBOX_AOT_PYTHON": sys.executable,
                "SIMBOX_AOT_PACKAGE": str(Path(__file__).parents[2]),
                "SIMBOX_AOT_FLUTTER": str(flutter),
                "SIMBOX_AOT_SNAPSHOT": str(snapshot),
                "SIMBOX_AOT_ENGINE": str(engine),
                "SIMBOX_AOT_STAGE": str(stage),
                "SIMBOX_AOT_DEADLINE": str(deadline),
            }
            args = ["dev", "flutter", "build", "--simulator", "--", str(project), *defines]
            run_x86sim(binary, args, timeout=deadline - time.monotonic(), env_overrides=child)
            bundle = output / "Runner.app"
            _verify_bundle(bundle, stage, engine)
            return f"Built {bundle} (Dart {mode} AOT, arm64 iOS Simulator)"
    except (OSError, RuntimeError, ValueError) as exc:
        raise HostCheckError(f"Flutter simulator AOT build failed: {exc}") from exc
