"""Exercise probe packaging up to the SDK boundary without an Android installation."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

BUILD = Path(__file__).resolve().parents[1] / "examples/physical-ios/android/build.sh"


@pytest.mark.parametrize("isolated", [False, True])
def test_probe_package_identity(tmp_path: Path, isolated: bool) -> None:
    # Stop at link so the test never generates credentials or signs an APK.
    tools = tmp_path / "build-tools/35.0.0"
    tools.mkdir(parents=True)
    # subprocess.run bounds the whole fixture, including hosts without GNU timeout.
    timeout = tmp_path / "timeout"
    timeout.write_text('#!/bin/sh\nshift\nexec "$@"\n')
    timeout.chmod(0o700)
    openssl = tmp_path / "openssl"
    openssl.write_text(
        '#!/bin/sh\n[ "$*" = "rand -hex 12" ] || exit 1\nprintf "%s\\n" "$TEST_SUFFIX"\n'
    )
    openssl.chmod(0o700)
    for tool in (tmp_path / "javac", tools / "d8"):
        tool.write_text("#!/bin/sh\nexit 0\n")
        tool.chmod(0o700)
    linker = tools / "aapt2"
    linker.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\nexit 42\n')
    linker.chmod(0o700)
    env = {
        "PATH": f"{tmp_path}:/usr/bin:/bin",
        "ANDROID_HOME": str(tmp_path),
        "SIMBOX_HOME": str(tmp_path / "probe data"),
        "LC_ALL": "C",
    }
    args = ["bash", str(BUILD), "--fixture"]
    if isolated:
        args.append("--isolated")
    packages = set()
    for suffix in ("ab" * 12, "cd" * 12):
        env["TEST_SUFFIX"] = suffix
        result = subprocess.run(args, env=env, capture_output=True, text=True, timeout=10)
        assert result.returncode == 42, result.stderr
        flags = result.stdout.splitlines()
        assets = Path(flags[flags.index("-A") + 1])
        assert (assets / "revision").read_text() == "0" * 40
        if isolated:
            package = flags[flags.index("--rename-manifest-package") + 1]
            assert re.fullmatch(r"org\.example\.simboxprobe\.p[0-9a-f]{24}", package)
            assert package.endswith(suffix)
            packages.add(package)
        else:
            assert "--rename-manifest-package" not in flags
    if isolated:
        assert len(packages) == 2


def test_unknown_probe_option_fails_before_build(tmp_path: Path) -> None:
    result = subprocess.run(
        ["bash", str(BUILD), "--fixture", "--isolate"],
        env={"PATH": "/usr/bin:/bin", "SIMBOX_HOME": str(tmp_path / "build")},
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 2
    assert "Usage:" in result.stderr
    assert not (tmp_path / "build").exists()
