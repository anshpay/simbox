from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from unittest.mock import Mock, call

import pytest
from apk_fixtures import apk_bytes, axml

from simbox.errors import FabricError
from simbox.fabric.android_upgrade import UpgradeState, run_retained_upgrades
from simbox.fabric.drivers.android import AndroidDriver

PACKAGE = "org.simbox.offlineexpenses"
HISTORY = hashlib.sha256(b"coffee:450,lunch:1200").hexdigest()


def signature(key: str) -> tuple[int, str, str, bool, bool]:
    return (
        0,
        f"Number of signers: 1\nSigner #1 certificate SHA-256 digest: {key * 64}",
        "",
        False,
        False,
    )


@pytest.fixture
def signer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Mock:
    monkeypatch.setenv("SIMBOX_HOME", str(tmp_path))
    monkeypatch.setattr("shutil.which", lambda name: sys.executable)
    for label in ("old", "stable", "broken", "fixed"):
        (tmp_path / label).write_bytes(apk_bytes(axml(PACKAGE, padding=label)))
    tool = Mock(return_value=signature("a"))
    monkeypatch.setattr("simbox.fabric.apk_upgrade.run_process_group_bounded", tool)
    return tool


def run(root: Path, driver: Mock, observe: Mock) -> list[bool]:
    results = run_retained_upgrades(
        driver,
        root / "old",
        {v: root / v for v in ("stable", "broken", "fixed")},
        package=PACKAGE,
        history_sha256=HISTORY,
        observe=observe,
        apksigner=sys.executable,
    )
    return [result.preserved for result in results]


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def assert_signer_calls(signer: Mock) -> Path:
    assert signer.call_count == 4
    staging = Path(signer.call_args_list[0].args[0][-1]).parent
    for index, invocation in enumerate(signer.call_args_list):
        assert invocation.args == (
            [sys.executable, "verify", "--verbose", "--print-certs", str(staging / f"{index}.apk")],
        )
        assert invocation.kwargs["timeout_seconds"] == 60
        assert invocation.kwargs["env"]["LC_ALL"] == "C"
    return staging


@pytest.mark.parametrize("inject_mismatch", [False, True])
def test_retained_comparison(tmp_path: Path, signer: Mock, inject_mismatch: bool) -> None:
    driver = Mock(spec=AndroidDriver)
    installed: dict[str, str] = {}
    baseline = digest(tmp_path / "old")
    originals = {v: digest(tmp_path / v) for v in ("stable", "broken", "fixed")}
    seen = set()

    def observe(name: str, package: str) -> UpgradeState:
        assert package == PACKAGE and signer.call_count == 4
        seen.add(name)
        (tmp_path / name).write_bytes(b"replaced")
        return UpgradeState(
            installed.get(name, baseline),
            "b" * 64 if inject_mismatch and name == "broken" and name in installed else HISTORY,
        )

    def install(name: str, path: Path) -> Mock:
        assert seen == set(originals)
        assert digest(path) == originals[name]
        installed[name] = digest(path)
        return Mock(ok=True)

    driver.install_app.side_effect = install
    driver.launch_app.return_value.ok = True
    assert run(tmp_path, driver, Mock(side_effect=observe)) == [True, not inject_mismatch, True]
    assert [call.args for call in driver.launch_app.call_args_list] == [
        (v, PACKAGE) for v in originals
    ]
    assert not list(tmp_path.glob("upgrade-*"))


def test_last_signer_blocks_all_device_access(tmp_path: Path, signer: Mock) -> None:
    signer.side_effect = [signature("a")] * 3 + [signature("b")]
    driver, observe = Mock(), Mock()
    with pytest.raises(FabricError, match="signer mismatch"):
        run(tmp_path, driver, observe)
    assert_signer_calls(signer)
    assert not driver.mock_calls and not observe.mock_calls


@pytest.mark.parametrize(
    "failure", ["baseline", "history", "install", "launch", "after", "missing", "drift"]
)
def test_fail_closed(tmp_path: Path, signer: Mock, failure: str) -> None:
    driver = Mock(spec=AndroidDriver)
    driver.install_app.return_value.ok = failure != "install"
    driver.launch_app.return_value.ok = failure != "launch"
    old = UpgradeState(digest(tmp_path / "old"), HISTORY)
    new = UpgradeState(digest(tmp_path / "stable"), HISTORY)
    wrong = UpgradeState(old.apk_sha256, "a" * 64)
    last = {"baseline": new, "history": wrong}.get(failure, old)
    after = {"after": old, "missing": UpgradeState(new.apk_sha256, "")}.get(failure, new)
    observations = iter(
        [
            ("stable", old),
            ("broken", old),
            ("fixed", last),
            ("stable", old),
            ("stable", after),
            ("broken", wrong),
        ]
    )

    def observe_state(name: str, package: str) -> UpgradeState:
        expected_name, state = next(observations)
        assert (name, package) == (expected_name, PACKAGE)
        return state

    observe = Mock(side_effect=observe_state)
    with pytest.raises(
        FabricError,
        match={
            "baseline": "installed APK",
            "history": "restored history",
            "install": "install failed",
            "launch": "launch failed",
            "after": "installed APK",
            "missing": "history evidence",
            "drift": "broken: restored history",
        }[failure],
    ):
        run(tmp_path, driver, observe)
    staging = assert_signer_calls(signer)
    names = ["stable", "broken", "fixed"]
    expected_calls = []
    if failure not in ("baseline", "history"):
        names.append("stable")
        expected_calls.append(call.install_app("stable", staging / "1.apk"))
        if failure != "install":
            expected_calls.append(call.launch_app("stable", PACKAGE))
            if failure != "launch":
                names.append("stable")
    if failure == "drift":
        names.append("broken")
    assert observe.call_args_list == [call(name, PACKAGE) for name in names]
    assert driver.mock_calls == expected_calls
    assert not list(tmp_path.glob("upgrade-*"))
