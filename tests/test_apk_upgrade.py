from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import Mock

import pytest
from apk_fixtures import apk_bytes, axml

from simbox.errors import FabricError, SubprocessError
from simbox.fabric.apk_upgrade import checked_upgrade_apks

PACKAGE = "com.ex.demo"


def evidence(*keys: str) -> tuple[int, str, str, bool, bool]:
    lines = [f"Number of signers: {len(keys)}"]
    for i, key in enumerate(keys, 1):
        lines.append(f"Signer #{i} certificate SHA-256 digest: {key * 64}")
    return 0, "\n".join(lines), "", False, False


@pytest.fixture
def verifier(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Mock:
    monkeypatch.setenv("SIMBOX_HOME", str(tmp_path))
    monkeypatch.setattr("shutil.which", lambda name: name if name == sys.executable else None)
    run = Mock(return_value=evidence("a"))
    monkeypatch.setattr("simbox.fabric.apk_upgrade.run_process_group_bounded", run)
    for name in ("old", "stable", "fixed"):
        (tmp_path / name).write_bytes(apk_bytes())
    return run


def test_checked_copies_survive_source_replacement(tmp_path: Path, verifier: Mock) -> None:
    old, stable = tmp_path / "old", tmp_path / "stable"
    verifier.side_effect = [evidence("a", "b"), evidence("B", "A")]
    with checked_upgrade_apks(old, stable, package=PACKAGE, apksigner=sys.executable) as paths:
        stable.write_bytes(b"replacement")
        assert [path.read_bytes() for path in paths] == [apk_bytes(), apk_bytes()]
        for call, path in zip(verifier.call_args_list, paths, strict=True):
            assert call.args[0] == [
                sys.executable,
                "verify",
                "--verbose",
                "--print-certs",
                str(path),
            ]
            assert call.kwargs["env"]["LC_ALL"] == "C"
    assert not paths[0].parent.exists()


@pytest.mark.parametrize(
    ("failure", "message"),
    [
        (evidence("b"), "signer mismatch"),
        (evidence("a", "b"), "signer mismatch"),
        (evidence(), "Incomplete"),
        (evidence("a", "a"), "Incomplete"),
        (
            (0, "Number of signers: 2\n" + evidence("a")[1].splitlines()[1], "", False, False),
            "Incomplete",
        ),
        (
            (
                0,
                "Number of signers: 1\nSigner #1 public key SHA-256 digest: " + "a" * 64,
                "",
                False,
                False,
            ),
            "Incomplete",
        ),
        ((1, evidence("a")[1], "", False, False), "verification failed"),
        ((0, evidence("a")[1], "", True, False), "verification failed"),
        (SubprocessError("timeout"), "unavailable"),
    ],
)
def test_last_failure_blocks_all_installs(
    tmp_path: Path, verifier: Mock, failure: object, message: str
) -> None:
    verifier.side_effect = [evidence("a"), evidence("a"), failure]
    with (
        pytest.raises(FabricError, match=message),
        checked_upgrade_apks(
            tmp_path / "old",
            tmp_path / "stable",
            tmp_path / "fixed",
            package=PACKAGE,
            apksigner=sys.executable,
        ),
    ):
        pytest.fail("device work must not start")
    assert not list(tmp_path.glob("upgrade-*"))


@pytest.mark.parametrize("data", [apk_bytes(axml("com.other.app")), b"bad zip"])
def test_package_required(tmp_path: Path, verifier: Mock, data: bytes) -> None:
    (tmp_path / "stable").write_bytes(data)
    with (
        pytest.raises(FabricError, match="APK"),
        checked_upgrade_apks(
            tmp_path / "old", tmp_path / "stable", package=PACKAGE, apksigner=sys.executable
        ),
    ):
        pytest.fail("device work must not start")
    assert verifier.call_count == 1


def test_no_verifier(tmp_path: Path, verifier: Mock) -> None:
    with (
        pytest.raises(FabricError, match="unavailable"),
        checked_upgrade_apks(
            tmp_path / "old",
            tmp_path / "stable",
            package=PACKAGE,
            apksigner=str(tmp_path / "missing"),
        ),
    ):
        pytest.fail("device work must not start")
    verifier.assert_not_called()


@pytest.mark.parametrize("label", ["V3.0 Signer:", "V2 Signer:", "V2 Signer #1:"])
def test_scheme_labelled_signer(tmp_path: Path, verifier: Mock, label: str) -> None:
    output = evidence("a")[1].replace("Signer #1", label)
    verifier.side_effect = [evidence("a"), (0, output, "", False, False)]
    with checked_upgrade_apks(
        tmp_path / "old", tmp_path / "stable", package=PACKAGE, apksigner=sys.executable
    ) as paths:
        assert len(paths) == 2
