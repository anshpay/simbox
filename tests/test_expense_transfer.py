from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from simbox import get_version
from simbox.examples.expenses import transfer

BUILD = {
    "package": "org.simbox.offlineexpenses.cw1219",
    "declared_permissions": ["android.permission.INTERNET", "android.permission.CAMERA"],
    "apk_sha256": "a" * 64,
    "signer_sha256": "b" * 64,
    "source_revision": "c" * 40,
    "sdk": 35,
    "abi": "x86_64",
    "image_sha256": "d" * 64,
    "service_revision": "e" * 40,
}
XML = """<map>
<boolean name="initialized" value="true" />
<string name="last_variant">old</string>
<boolean name="drop_on_reconnect" value="false" />
<string name="rows">e-coffee|coffee|4.50|EUR|pending
e-lunch|lunch|12.00|EUR|pending</string>
<string name="write_id">01234567-89ab-4cde-8123-456789abcdef</string>
</map>"""


def write(path: Path, data: str) -> None:
    path.write_text(data)
    path.chmod(0o600)


def run(home: Path, action: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-P", "-m", "simbox.examples.expenses.transfer", action],
        cwd=home,
        env={
            **os.environ,
            "LC_ALL": "C",
            "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
        },
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )


@pytest.fixture
def homes(tmp_path: Path) -> tuple[Path, Path]:
    a, b = tmp_path / "a", tmp_path / "b"
    for home in (a, b):
        home.mkdir(mode=0o700)
        write(home / "version", get_version() + "\n")
        write(home / "inventory.json", json.dumps(BUILD))
    write(a / "observed.json", json.dumps(BUILD))
    write(a / "expenses.xml", XML)
    write(
        a / "expenses.json",
        '[{"amount":4.5,"currency":"EUR","description":"coffee","id":"e-coffee"}]',
    )
    write(a / "permission.json", '{"android.permission.CAMERA": false}')
    return a, b


def deliver(a: Path, b: Path) -> bytes:
    result = run(a, "produce")
    assert result.returncode == 0, result.stderr
    archive = a / "coffee.simstate"
    data = archive.read_bytes()
    assert result.stdout == hashlib.sha256(data).hexdigest() + "\n"
    write(b / "approved.sha256", result.stdout)
    shutil.copy(archive, b)
    return data


def test_once(homes: tuple[Path, Path]) -> None:
    a, b = homes
    data = deliver(a, b)
    collision = run(a, "produce")
    assert collision.returncode == 1
    assert "Destination occupied" in collision.stderr
    assert not collision.stdout
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda _: run(b, "fork"), range(2)))
    assert sorted(r.returncode for r in results) == [0, 1], results
    child = b / "consumed/state-forks/coffee"
    documents = child / "files/Documents"
    assert {p.name for p in documents.iterdir()} == {
        "expenses.xml",
        "expenses.json",
        "permission.json",
    }
    assert "00000000-0000-4000-8000-000000000000" in (documents / "expenses.xml").read_text()
    for name in ("expenses.json", "permission.json"):
        assert (documents / name).read_bytes() == (a / name).read_bytes()
    write(documents / "expenses.xml", "edited")
    assert run(b, "fork").returncode == 1
    assert (documents / "expenses.xml").read_text() == "edited"
    for home in homes:
        assert (home / "coffee.simstate").read_bytes() == data
        assert not list(home.glob(".expenses-*"))
    shutil.rmtree(child)
    assert run(b, "fork").returncode == 1
    assert not child.exists()


@pytest.mark.parametrize(
    "case",
    [
        "pin",
        "version",
        "inventory",
        "tamper",
        "link",
        "hardlink",
        "fifo",
        "size",
        "mode",
        "home",
        "duplicate",
    ],
)
def test_refuse(homes: tuple[Path, Path], case: str) -> None:
    a, b = homes
    data = deliver(a, b)
    archive = b / "coffee.simstate"
    match case:
        case "pin":
            write(b / "approved.sha256", "0" * 64)
        case "version":
            write(b / "version", get_version() + ".dev1\n")
        case "inventory":
            write(b / "inventory.json", json.dumps(dict(BUILD, sdk=36)))
        case "tamper":
            archive.write_bytes(data + b"private-sentinel")
            write(b / "approved.sha256", hashlib.sha256(archive.read_bytes()).hexdigest())
        case "link" | "hardlink" | "fifo":
            archive.unlink()
            if case == "link":
                archive.symlink_to(a / archive.name)
            elif case == "hardlink":
                archive.hardlink_to(a / archive.name)
            else:
                os.mkfifo(archive)
        case "size":
            archive.write_bytes(b"x" * 16385)
        case "mode":
            archive.chmod(0o640)
        case "home":
            b.chmod(0o750)
        case "duplicate":
            write(b / "inventory.json", '{"sdk":35,' + json.dumps(BUILD)[1:])
    result = run(b, "fork")
    assert result.returncode == 1
    assert not result.stdout
    assert "private-sentinel" not in result.stderr
    assert not os.path.lexists(b / "consumed")
    assert not list(b.glob(".expenses-*"))


def test_rename_unavailable(
    homes: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    a, _ = homes
    monkeypatch.chdir(a)
    monkeypatch.setattr(sys, "argv", ["transfer", "produce"])
    monkeypatch.setattr(transfer, "try_rename_noreplace", lambda src, dst: None)
    previous = os.umask(0o077)
    try:
        assert transfer.main() == 1
    finally:
        os.umask(previous)
    result = capsys.readouterr()
    assert "atomic no-replace rename" in result.err
    assert "occupied" not in result.err
    assert not result.out
    assert not os.path.lexists(a / "coffee.simstate")
    assert not list(a.glob(".expenses-*"))


def test_collisions(homes: tuple[Path, Path]) -> None:
    a, b = homes
    archive = a / "coffee.simstate"
    archive.symlink_to(b / "missing")
    assert run(a, "produce").returncode == 1
    assert archive.is_symlink()
    archive.unlink()
    deliver(a, b)
    (b / "consumed").symlink_to(a)
    assert run(b, "fork").returncode == 1
    assert not (a / "state-forks").exists()


def test_observed_mismatch(homes: tuple[Path, Path]) -> None:
    a, _ = homes
    write(a / "observed.json", json.dumps(dict(BUILD, sdk=36)))
    assert run(a, "produce").returncode == 1
    assert not (a / "coffee.simstate").exists()
