from __future__ import annotations

import os
import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from simbox.examples.expenses.handoff import CAMERA, PACKAGE

ROOT = Path(__file__).parents[1] / "examples" / "offline-expenses"
ANDROID = "{http://schemas.android.com/apk/res/android}"
INTERNET = "android.permission.INTERNET"


@pytest.fixture(autouse=True)
def _isolate_bash_startup(monkeypatch: pytest.MonkeyPatch) -> None:
    # Noninteractive Bash reads this file before build.sh, including via its shebang.
    monkeypatch.delenv("BASH_ENV", raising=False)


def test_only_handoff_declares_camera_and_enables_debugging() -> None:
    ordinary = ET.parse(ROOT / "AndroidManifest.xml").getroot()  # noqa: S314 - checked-in fixture
    debug = ET.parse(ROOT / "handoff/AndroidManifest.xml").getroot()  # noqa: S314 - checked-in fixture
    for root, permissions, flag in (
        (ordinary, [INTERNET], "false"),
        (debug, [INTERNET, CAMERA], "true"),
    ):
        assert [p.get(ANDROID + "name") for p in root.findall("uses-permission")] == permissions
        app = root.find("application")
        assert app is not None
        assert app.get(ANDROID + "debuggable", "false") == flag
        assert app.get(ANDROID + "allowBackup") == "false"
    for source in ROOT.rglob("*.java"):
        code = source.read_text()
        assert "requestPermissions" not in code
        assert "CAMERA" not in code


@pytest.mark.parametrize(
    ("args", "suffix"),
    [
        (["old", "--handoff-debug"], "other"),
        (["old", "--handoff"], ""),
        (["old", "--handoff-debug", "extra"], ""),
        (["", "--handoff-debug"], ""),
    ],
)
def test_invalid_profile_fails_before_build(tmp_path: Path, args: list[str], suffix: str) -> None:
    home = tmp_path / "unused"
    result = subprocess.run(
        ["bash", str(ROOT / "build.sh"), *args],
        env={
            **os.environ,
            "LC_ALL": "C",
            "ANDROID_HOME": "",
            "SIMBOX_HOME": str(home),
            "SIMBOX_EXPENSES_SUFFIX": suffix,
        },
        timeout=10,
    )
    assert result.returncode == 2
    assert not home.exists()


def test_signed_handoff_set_leaves_default_apk_intact(tmp_path: Path) -> None:
    sdk = Path(os.environ.get("ANDROID_HOME", ""))
    tools = sdk / "build-tools/35.0.0"
    if not (tools / "aapt2").is_file() or not (sdk / "platforms/android-35/android.jar").is_file():
        pytest.skip("Requires Android SDK 35 and Build Tools 35.0.0")

    def run(*args: str | Path) -> str:
        return subprocess.run(
            args,
            check=True,
            text=True,
            capture_output=True,
            timeout=90,
            env={
                **os.environ,
                "LC_ALL": "C",
                "SIMBOX_HOME": str(tmp_path),
                "SIMBOX_EXPENSES_SUFFIX": "",
            },
        ).stdout.strip()

    def signer(apk: Path) -> str:
        certs = run(tools / "apksigner", "verify", "--print-certs", apk)
        digests = re.findall(r"Signer #\d+ certificate SHA-256 digest: ([a-f0-9]{64})", certs)
        assert len(digests) == 1
        return digests[0]

    build = ROOT / "build.sh"
    default = Path(run(build))
    assert default == tmp_path / "offline-expenses/OfflineExpenses-fixed.apk"
    original = default.read_bytes()
    ordinary_signer = signer(default)
    dump = run(tools / "aapt2", "dump", "badging", default)
    assert "package: name='org.simbox.offlineexpenses'" in dump
    assert "application-debuggable" not in dump
    assert re.findall(r"uses-permission: name='([^']+)'", dump) == [INTERNET]

    signers = set()
    for index, variant in enumerate(("old", "stable", "broken", "fixed"), 1):
        apk = Path(run(build, variant, "--handoff-debug"))
        assert apk == tmp_path / "offline-expenses-handoff-debug" / f"OfflineExpenses-{variant}.apk"
        signers.add(signer(apk))
        dump = run(tools / "aapt2", "dump", "badging", apk)
        assert f"package: name='{PACKAGE}' versionCode='{index * 100}'" in dump
        assert "launchable-activity: name='org.simbox.offlineexpenses.Expenses'" in dump
        assert "application-debuggable" in dump.splitlines()
        assert re.findall(r"uses-permission: name='([^']+)'", dump) == [INTERNET, CAMERA]
    assert len(signers) == 1
    assert ordinary_signer not in signers
    assert default.read_bytes() == original
