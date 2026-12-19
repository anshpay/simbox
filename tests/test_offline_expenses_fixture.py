from __future__ import annotations

import json
import os
import re
import runpy
import stat
import subprocess
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1] / "examples" / "offline-expenses"


def test_fixture_sources_are_self_contained() -> None:
    assert "org.simbox.offlineexpenses" in (ROOT / "AndroidManifest.xml").read_text()
    assert "pending=coffee" in (ROOT / "build.sh").read_text()


def test_fixture_versions_are_spaced_and_ordered() -> None:
    script = (ROOT / "build.sh").read_text()
    assert "old) version_code=100; version_name=1.0.0" in script
    assert "stable) version_code=200; version_name=1.1.0" in script
    assert "broken) version_code=300; version_name=1.2.0" in script
    assert "fixed) version_code=400; version_name=1.3.0" in script
    assert '--version-code "$version_code"' in script
    assert '--version-name "$version_name"' in script


def test_built_apks_expose_metadata_and_allow_skipping_stable(tmp_path: Path) -> None:
    sdk = Path(os.environ.get("ANDROID_HOME", ""))
    aapt2 = sdk / "build-tools" / "35.0.0" / "aapt2"
    if not aapt2.is_file():
        pytest.skip("Android SDK 35 is required for APK metadata verification")
    env = {
        **os.environ,
        "ANDROID_HOME": str(sdk),
        "SIMBOX_HOME": str(tmp_path),
        "SIMBOX_EXPENSES_SUFFIX": "",
        "LC_ALL": "C",
    }
    for variant in ("old", "stable", "broken", "fixed"):
        subprocess.run(
            ["bash", str(ROOT / "build.sh"), variant],
            env=env,
            check=True,
            capture_output=True,
            text=True,
            timeout=90,
        )
    metadata: dict[str, tuple[int, str]] = {}
    for variant in ("old", "stable", "broken", "fixed"):
        apk = tmp_path / "offline-expenses" / f"OfflineExpenses-{variant}.apk"
        dump = subprocess.run(
            [str(aapt2), "dump", "badging", str(apk)],
            env=env,
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout
        line = next(row for row in dump.splitlines() if row.startswith("package:"))
        match = re.search(r"name='([^']+)' versionCode='([0-9]+)' versionName='([^']+)'", line)
        assert match is not None
        assert match.group(1) == "org.simbox.offlineexpenses"
        metadata[variant] = (int(match.group(2)), match.group(3))
    assert metadata == {
        "old": (100, "1.0.0"),
        "stable": (200, "1.1.0"),
        "broken": (300, "1.2.0"),
        "fixed": (400, "1.3.0"),
    }
    assert metadata["old"][0] < metadata["broken"][0]
    assert metadata["stable"][0] < metadata["broken"][0]


def test_sync_service_is_duplicate_safe(tmp_path: Path) -> None:
    proc = subprocess.Popen(
        [sys.executable, str(ROOT / "service.py"), "--port", "0", "--data-dir", str(tmp_path)],
        stdout=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    port = int(proc.stdout.readline().strip())
    try:
        payload = json.dumps({"id": "e1", "amount": 4.5}).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/expenses",
            data=payload,
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        assert urllib.request.urlopen(req, timeout=2).status == 201  # noqa: S310
        assert urllib.request.urlopen(req, timeout=2).status == 200  # noqa: S310
        data = json.loads(
            urllib.request.urlopen(f"http://127.0.0.1:{port}/expenses", timeout=2).read()
        )
        assert data == [{"amount": 4.5, "id": "e1"}]
    finally:
        proc.terminate()
        proc.wait(timeout=2)


def test_sync_service_rejects_huge_amount_and_conflict(tmp_path: Path) -> None:
    proc = subprocess.Popen(
        [sys.executable, str(ROOT / "service.py"), "--port", "0", "--data-dir", str(tmp_path)],
        stdout=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    port = int(proc.stdout.readline().strip())
    try:

        def post(item: object) -> int:
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/expenses",
                data=json.dumps(item).encode(),
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            try:
                return urllib.request.urlopen(req, timeout=2).status  # noqa: S310
            except urllib.error.HTTPError as exc:
                return exc.code

        assert post({"id": "huge", "amount": 10**400}) == 400
        assert post({"id": "same", "amount": 1}) == 201
        assert post({"id": "same", "amount": 2}) == 409
    finally:
        proc.terminate()
        proc.wait(timeout=2)


def test_default_instances_are_private(tmp_path: Path) -> None:
    env = {**__import__("os").environ, "SIMBOX_HOME": str(tmp_path)}
    procs = [
        subprocess.Popen(
            [sys.executable, str(ROOT / "service.py"), "--port", "0"],
            stdout=subprocess.PIPE,
            text=True,
            env=env,
        )
        for _ in range(2)
    ]
    try:
        ports = [int(p.stdout.readline().strip()) for p in procs if p.stdout]
        assert len(ports) == 2
        assert len(list((tmp_path / "offline-expenses").iterdir())) == 2
    finally:
        for p in procs:
            p.terminate()
            p.wait(timeout=2)


@pytest.mark.parametrize(
    "bad",
    [
        b"",
        b"\xff",
        b"[",
        b"{}",
        b"[null]",
        b'[{"id":"ok","amount":1},{"id":"bad id","amount":2}]',
        b'[{"id":"a","amount":true}]',
        b'[{"id":"a","amount":NaN}]',
        b'[{"id":"a","amount":0}]',
        b'[{"id":"a","amount":1,"currency":"EUR"}]',
        b'[{"id":"a","amount":1,"currency":"eur","description":"coffee"}]',
        b'[{"id":"a","amount":1,"amount":2}]',
        b'[{"id":"a","amount":1},{"id":"a","amount":2}]',
    ],
)
def test_invalid_history_blocks_startup_and_updates(tmp_path: Path, bad: bytes) -> None:
    store_type = runpy.run_path(str(ROOT / "service.py"))["Store"]
    store = store_type(tmp_path)
    first = {"id": "a", "amount": 1}
    second = {"id": "b", "amount": 2, "description": "tea", "currency": "EUR"}
    assert store.add(first)
    path = tmp_path / "expenses.json"
    original = path.read_bytes()
    path.write_bytes(bad)
    with pytest.raises(
        ValueError, match=r"schema|amount|currency|duplicate|expense list|decode|Expecting"
    ):
        store_type(tmp_path)
    with pytest.raises(
        ValueError, match=r"schema|amount|currency|duplicate|expense list|decode|Expecting"
    ):
        store.add(second)
    assert path.read_bytes() == bad
    path.write_bytes(original)
    recovered = store_type(tmp_path)
    assert not recovered.add(first)
    assert recovered.add(second)
    assert not store_type(tmp_path).add(second)
    assert json.loads(path.read_bytes()) == [first, second]


def test_unreadable_history_is_preserved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store_type = runpy.run_path(str(ROOT / "service.py"))["Store"]
    store = store_type(tmp_path)
    path = tmp_path / "expenses.json"
    original = b'[{"id":"a","amount":1}]'
    path.write_bytes(original)

    def deny(path: Path, encoding: str) -> str:
        raise PermissionError(path)

    monkeypatch.setattr(Path, "read_text", deny)
    with pytest.raises(PermissionError):
        store_type(tmp_path)
    with pytest.raises(PermissionError):
        store.add({"id": "b", "amount": 2})
    assert path.read_bytes() == original


def test_dangling_history_link_is_not_a_new_store(tmp_path: Path) -> None:
    path = tmp_path / "expenses.json"
    path.symlink_to("missing")
    with pytest.raises(ValueError, match="regular"):
        runpy.run_path(str(ROOT / "service.py"))["Store"](tmp_path)
    assert path.is_symlink()


@pytest.mark.parametrize("external_change", [False, True])
def test_retry_after_directory_sync_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, external_change: bool
) -> None:
    store_type = runpy.run_path(str(ROOT / "service.py"))["Store"]
    store = store_type(tmp_path)
    first = {"id": "first", "amount": 1}
    pending = {"id": "pending", "amount": 2}
    other = {"id": "other", "amount": 3}
    assert store.add(first)
    fsync = os.fsync

    def fail_directory_sync(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError("directory sync failed")
        fsync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", fail_directory_sync)
        for _ in range(2):
            with pytest.raises(OSError, match="directory sync failed"):
                store.add(pending)
            assert store.items == [first]
            assert store.load() == [first, pending]

    if external_change:
        assert store_type(tmp_path).add(other)
        with pytest.raises(ValueError, match="history changed"):
            store.add(pending)
    else:
        with ThreadPoolExecutor(max_workers=2) as pool:
            assert list(pool.map(store.add, [pending, other])) == [False, True]
        assert store.items == [first, pending, other]

    restarted = store_type(tmp_path)
    assert restarted.items == [first, pending, other]
    assert not restarted.add(pending)


def test_file_sync_failure_leaves_history_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store_type = runpy.run_path(str(ROOT / "service.py"))["Store"]
    store = store_type(tmp_path)
    first = {"id": "first", "amount": 1}
    second = {"id": "second", "amount": 2}
    assert store.add(first)

    def fail_file_sync(fd: int) -> None:
        assert stat.S_ISREG(os.fstat(fd).st_mode)
        raise OSError("file sync failed")

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", fail_file_sync)
        with pytest.raises(OSError, match="file sync failed"):
            store.add(second)
    assert store.items == store.load() == [first]
    assert store.add(second)
    assert store_type(tmp_path).items == [first, second]


@pytest.mark.parametrize("suffix", ["../escape", "two.parts", "1app", "x" * 33])
def test_invalid_package_suffix_fails_before_build(tmp_path: Path, suffix: str) -> None:
    result = subprocess.run(
        ["bash", str(ROOT / "build.sh")],
        env={"SIMBOX_HOME": str(tmp_path), "SIMBOX_EXPENSES_SUFFIX": suffix, "LC_ALL": "C"},
        capture_output=True,
        timeout=5,
    )
    assert result.returncode == 2
    assert b"invalid SIMBOX_EXPENSES_SUFFIX" in result.stderr
    assert not (tmp_path / "offline-expenses").exists()
