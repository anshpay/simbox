from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from simbox.errors import FabricError
from simbox.fabric.simstate import create_simstate
from simbox.fabric.state_fork import fork_simstate
from simbox.fabric.synthetic_history import replay_history, retain_history
from simbox.paths import SimboxPaths


def test_synthetic_skipped_upgrade(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "runs")
    archive = tmp_path / "offline.simstate"
    pin = retain_history(paths, archive)
    expected = (("bus", 325), ("lunch", 1299))
    clean = replay_history(paths, "broken")
    assert clean.evidence == "synthetic-linux"
    assert clean.passed and clean.local == clean.server == expected
    for _ in range(2):
        loss = replay_history(paths, "broken", history=archive, parent_sha256=pin)
        assert not loss.passed and loss.local == loss.server == expected[:1]
    sibling = fork_simstate(paths, archive, name="sibling", parent_sha256=pin)
    ledger = sibling.workspace / "files/Documents/expenses.json"
    original = ledger.read_bytes()
    recovered = replay_history(paths, "stable", history=archive, parent_sha256=pin, interrupt=True)
    assert recovered.committed_before_retry == expected[:1]
    assert recovered.attempts == ("bus", "bus", "lunch")
    assert recovered.passed and recovered.local == recovered.server == expected
    fixed = replay_history(paths, "fixed", history=archive, parent_sha256=pin)
    assert fixed.passed and fixed.attempts == ("bus", "lunch")
    assert ledger.read_bytes() == original
    assert list(paths.home.iterdir()) == [sibling.workspace.parent]
    assert list(sibling.workspace.parent.iterdir()) == [sibling.workspace]
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == pin


def test_synthetic_pin_and_no_replace(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "runs")
    archive = tmp_path / "offline.simstate"
    pin = retain_history(paths, archive)
    with pytest.raises(FabricError, match="already exists"):
        retain_history(paths, archive)
    with pytest.raises(FabricError, match="both"):
        replay_history(paths, "stable", history=archive)
    with pytest.raises(FabricError, match="mismatch"):
        replay_history(paths, "stable", history=archive, parent_sha256="0" * 64)
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == pin


def test_wrong_history_with_valid_digest(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "runs")
    archive = tmp_path / "other.simstate"
    create_simstate(
        archive,
        name="other",
        bundle_id="org.example.expenses",
        platform="linux",
        files_map={"Documents/expenses.json": b"{}"},
    )
    pin = hashlib.sha256(archive.read_bytes()).hexdigest()
    with pytest.raises(FabricError, match="v1 offline"):
        replay_history(paths, "stable", history=archive, parent_sha256=pin)
    assert not list(paths.home.iterdir())


@pytest.mark.parametrize(
    ("bundle_id", "platform"),
    [
        ("org.example.other", "linux"),
        ("org.example.expenses", "ios"),
        ("org.example.other", "ios"),
    ],
)
def test_replay_rejects_wrong_identity(tmp_path: Path, bundle_id: str, platform: str) -> None:
    paths = SimboxPaths(home=tmp_path / "runs")
    genuine = tmp_path / "offline.simstate"
    pin = retain_history(paths, genuine)
    source = fork_simstate(paths, genuine, name="source", parent_sha256=pin)
    ledger = (source.workspace / "files/Documents/expenses.json").read_bytes()
    archive = tmp_path / "other.simstate"
    create_simstate(
        archive,
        name="synthetic-expenses",
        bundle_id=bundle_id,
        platform=platform,
        files_map={"Documents/expenses.json": ledger},
    )
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    with pytest.raises(FabricError, match=r"bundle|platform"):
        replay_history(paths, "stable", history=archive, parent_sha256=digest)
