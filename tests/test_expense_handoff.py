from __future__ import annotations

import gzip
import hashlib
from dataclasses import replace
from pathlib import Path

import pytest

from simbox.errors import FabricError
from simbox.examples.expenses.handoff import (
    PACKAGE,
    ExpenseIdentity,
    produce_expenses,
    verified_expenses,
)
from simbox.fabric.simstate import create_simstate, extract_simstate, load_simstate
from simbox.fabric.state_fork import checkpoint_simstate, fork_simstate
from simbox.paths import SimboxPaths

BUILD = ExpenseIdentity(
    PACKAGE,
    ("android.permission.INTERNET", "android.permission.CAMERA"),
    "a" * 64,
    "b" * 64,
    "c" * 40,
    35,
    "x86_64",
    "d" * 64,
    "e" * 40,
)
XML = b"""<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<map>
    <string name="write_id">01234567-89ab-4cde-8123-456789abcdef</string>
    <string name="rows">e-coffee|coffee|4.50|EUR|pending
e-lunch|lunch|12.00|EUR|pending</string>
    <boolean name="initialized" value="true" />
    <boolean name="drop_on_reconnect" value="false" />
    <string name="last_variant">old</string>
</map>
"""
LEDGER = b'[{"amount":4.5,"currency":"EUR","description":"coffee","id":"e-coffee"}]'
DENIED = b'{"android.permission.CAMERA": false}'


@pytest.fixture
def home(tmp_path: Path) -> Path:
    directory = tmp_path / "expenses"
    directory.mkdir(mode=0o700)
    return directory


def produce(
    paths: SimboxPaths,
    xml: bytes = XML,
    ledger: bytes = LEDGER,
    permission: bytes = DENIED,
    observed: ExpenseIdentity = BUILD,
) -> bytes:
    return produce_expenses(
        paths,
        observed=observed,
        expected=BUILD,
        preferences=xml,
        ledger=ledger,
        permission=permission,
    )


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_isolation(home: Path) -> None:
    paths = SimboxPaths(home=home)
    archive = produce(paths)
    assert produce(paths, XML.replace(b"01234567", b"11111111")) == archive
    assert produce(paths, XML.replace(b"pending\n", b"pending&#10;")) == archive
    pin = digest(archive)
    with verified_expenses(paths, archive, expected=BUILD, expected_sha256=pin) as parent:
        assert parent.stat().st_mode & 0o777 == 0o600
        fixture = load_simstate(parent)
        assert not fixture.permissions and not fixture.defaults and not fixture.notes
        for name in ("a", "b"):
            fork = fork_simstate(
                paths,
                parent,
                name=name,
                parent_sha256=pin,
                expected_bundle_id=PACKAGE,
                expected_platform="android",
            )
            docs = fork.workspace / "files/Documents"
            assert sorted(p.name for p in docs.iterdir()) == [
                "expenses.json",
                "expenses.xml",
                "permission.json",
            ]
            assert (docs / "expenses.json").read_bytes() == LEDGER
            assert (docs / "permission.json").read_bytes() == DENIED
            normalized = (docs / "expenses.xml").read_bytes()
            assert b"01234567" not in normalized and produce(paths, normalized) == archive
        (home / "state-forks/a/files/Documents/expenses.json").write_bytes(b"[]")
        child = home / "child.simstate"
        saved = checkpoint_simstate(paths, child, name="a", parent=parent, parent_sha256=pin)
        assert saved.parent_sha256 == pin
        extract_simstate(child, home / "saved")
        assert (home / "saved/files/Documents/expenses.json").read_bytes() == b"[]"
        assert (home / "state-forks/b/files/Documents/expenses.json").read_bytes() == LEDGER
        assert parent.read_bytes() == archive
    assert not parent.parent.exists()


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (b"old", b"broken"),
        (b"true", b"false"),
        (b"false", b"true"),
        (b"pending", b"acked"),
        (b"4.50", b"4.51"),
        (b"12.00", b"12"),
        (b"EUR", b"USD"),
        (b"lunch", b"coffee"),
        (b"01234567", b"sentinel"),
        (b"4cde", b"1cde"),
        (b"<map>", b'<map extra="sentinel">'),
        (b"<map>", b'<!DOCTYPE map [<!ENTITY x "sentinel">]><map>'),
        (b"</map>", b'<string name="last_variant">old</string></map>'),
        (b"</map>", b"sentinel</map>"),
        (b"write_id", b"unknown"),
        (b"<map>", b" " * 4096 + b"<map>"),
    ],
)
def test_preferences(home: Path, old: bytes, new: bytes) -> None:
    with pytest.raises(FabricError) as exc:
        produce(SimboxPaths(home=home), XML.replace(old, new))
    assert "sentinel" not in str(exc.value)
    assert not list(home.iterdir())


@pytest.mark.parametrize(
    "permission",
    [
        b"",
        b"{}",
        DENIED.replace(b"false", b"true"),
        DENIED.replace(b"false", b"0"),
        DENIED.replace(b"false", b'"false"'),
        DENIED.replace(b"CAMERA", b"OTHER"),
        DENIED[:-1] + b',"android.permission.CAMERA": false}',
        DENIED[:-1] + b',"extra": false}',
    ],
)
def test_permission(home: Path, permission: bytes) -> None:
    with pytest.raises(FabricError):
        produce(SimboxPaths(home=home), permission=permission)


@pytest.mark.parametrize(
    "ledger",
    [
        b"[]",
        LEDGER.replace(b"4.5", b'"4.50"'),
        LEDGER.replace(b"coffee", b"lunch"),
        LEDGER[:-1] + b"," + LEDGER[1:],
        LEDGER.replace(b"{", b'{"amount":4.5,'),
        LEDGER.replace(b"{", b'{"extra":0,'),
    ],
)
def test_ledger(home: Path, ledger: bytes) -> None:
    with pytest.raises(FabricError):
        produce(SimboxPaths(home=home), ledger=ledger)


@pytest.mark.parametrize(
    "other",
    [
        replace(BUILD, package=PACKAGE + ".other"),
        replace(BUILD, declared_permissions=("android.permission.INTERNET",)),
        replace(BUILD, apk_sha256="1" * 64),
        replace(BUILD, signer_sha256="2" * 64),
        replace(BUILD, source_revision="3" * 40),
        replace(BUILD, sdk=True),
        replace(BUILD, abi="arm64-v8a"),
        replace(BUILD, image_sha256="4" * 64),
        replace(BUILD, service_revision="5" * 40),
    ],
)
def test_independent_identity(home: Path, other: ExpenseIdentity) -> None:
    paths = SimboxPaths(home=home)
    archive = produce(paths)
    with pytest.raises(FabricError):
        produce(paths, observed=other)
    with (
        pytest.raises(FabricError),
        verified_expenses(paths, archive, expected=other, expected_sha256=digest(archive)),
    ):
        pytest.fail("unverified parent exposed")
    assert not list(home.iterdir())


def test_tampering(home: Path) -> None:
    paths = SimboxPaths(home=home)
    archive = produce(paths)
    bad = home / "bad.simstate"
    with verified_expenses(
        paths, archive, expected=BUILD, expected_sha256=digest(archive)
    ) as parent:
        original = extract_simstate(parent, home / "original")
    documents = home / "original/files/Documents"
    files = {"Documents/" + p.name: p.read_bytes() for p in documents.iterdir()}
    create_simstate(
        bad,
        state_id=original.state_id,
        created_at=original.created_at,
        name="Reconstructed-expenses",
        bundle_id=PACKAGE,
        platform="android",
        files_map={**files, "Documents/permission.json": b'{"android.permission.CAMERA": true}'},
    )
    altered = bad.read_bytes()
    create_simstate(
        bad,
        state_id=original.state_id,
        created_at=original.created_at,
        name=original.name,
        bundle_id=PACKAGE,
        platform="android",
        files_map={**files, "Documents/extra": b"sentinel"},
    )
    extra = bad.read_bytes()
    create_simstate(
        bad,
        state_id=original.state_id,
        created_at=original.created_at,
        name=original.name,
        bundle_id=PACKAGE,
        platform="android",
        files_map=files,
        permissions={"camera": "grant"},
    )
    directive = bad.read_bytes()
    bad.unlink()
    for data in (
        archive + b"sentinel",
        archive[:-1],
        gzip.compress(bytes(1000000)),
        bytes(16385),
        altered,
        extra,
        directive,
    ):
        with (
            pytest.raises(FabricError) as error,
            verified_expenses(paths, data, expected=BUILD, expected_sha256=digest(data)),
        ):
            pytest.fail("unverified parent exposed")
        assert "sentinel" not in str(error.value)
    with (
        pytest.raises(FabricError),
        verified_expenses(paths, archive, expected=BUILD, expected_sha256="0" * 64),
    ):
        pytest.fail("unpinned parent exposed")
    assert list(home.iterdir()) == [home / "original"]


def test_unsafe_home(home: Path) -> None:
    link = home / "link"
    link.symlink_to(home)
    with pytest.raises(FabricError):
        produce(SimboxPaths(home=link))
    assert list(home.iterdir()) == [link]
