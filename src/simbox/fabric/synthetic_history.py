"""Synthetic Linux expense fixture. No device, APK or network service is involved."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from simbox.core.fs import atomic_write_json, read_bounded_regular_bytes
from simbox.errors import FabricError
from simbox.fabric.simstate import MAX_SIMSTATE_WIRE_BYTES, create_simstate
from simbox.fabric.state_fork import checkpoint_simstate, fork_simstate
from simbox.paths import SimboxPaths

Build = Literal["stable", "broken", "fixed"]
Expenses = tuple[tuple[str, int], ...]
EXPECTED: Expenses = (("bus", 325), ("lunch", 1299))
_BUNDLE_ID = "org.example.expenses"
_PLATFORM = "linux"
_LEDGER = "expenses.json"


def _offline(version: int) -> dict[str, object]:
    return {"version": version, "expenses": dict(EXPECTED), "pending": [key for key, _ in EXPECTED]}


def retain_history(paths: SimboxPaths, destination: Path) -> str:
    """Save a write-once v1 checkpoint and return its external SHA-256 pin."""
    paths.home.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(dir=paths.home) as tmp:
        private = SimboxPaths(home=Path(tmp))
        seed = private.home / "install.simstate"
        create_simstate(
            seed,
            name="synthetic-expenses",
            bundle_id=_BUNDLE_ID,
            platform=_PLATFORM,
            notes="Synthetic Linux fixture",
        )
        digest = hashlib.sha256(
            read_bounded_regular_bytes(seed, MAX_SIMSTATE_WIRE_BYTES)
        ).hexdigest()
        fork = fork_simstate(private, seed, name="offline", parent_sha256=digest)
        files = fork.workspace / "files/Documents"
        files.mkdir(parents=True, exist_ok=True)
        atomic_write_json(files / _LEDGER, _offline(1), mode=0o600)
        checkpoint_simstate(private, destination, name="offline", parent=seed, parent_sha256=digest)
    return hashlib.sha256(
        read_bounded_regular_bytes(destination, MAX_SIMSTATE_WIRE_BYTES)
    ).hexdigest()


@dataclass(frozen=True)
class SyntheticResult:
    build: Build
    evidence: Literal["synthetic-linux"] = field(default="synthetic-linux", init=False)
    parent_sha256: str | None
    local: Expenses
    server: Expenses
    pending: tuple[str, ...]
    attempts: tuple[str, ...]
    committed_before_retry: Expenses | None

    @property
    def passed(self) -> bool:
        return self.local == self.server == EXPECTED and not self.pending


def _sync(ledger: Path, service: Path, attempts: list[str], *, interrupt: bool = False) -> None:
    # Reload both stores on each invocation, including after a lost acknowledgement.
    state = json.loads(read_bounded_regular_bytes(ledger, 4096))
    with closing(sqlite3.connect(service)) as db:
        db.execute("CREATE TABLE IF NOT EXISTS expenses (id TEXT PRIMARY KEY, cents INTEGER)")
        while state["pending"]:
            key = state["pending"][0]
            attempts.append(key)
            with db:
                db.execute(
                    "INSERT INTO expenses VALUES (?, ?) ON CONFLICT(id) DO NOTHING",
                    (key, state["expenses"][key]),
                )
            if interrupt:
                return
            state["pending"].pop(0)
            atomic_write_json(ledger, state, mode=0o600)


def _committed(service: Path) -> Expenses:
    with closing(sqlite3.connect(service)) as db:
        return tuple(db.execute("SELECT id, cents FROM expenses ORDER BY id"))


def replay_history(
    paths: SimboxPaths,
    build: Build,
    *,
    history: Path | None = None,
    parent_sha256: str | None = None,
    interrupt: bool = False,
) -> SyntheticResult:
    """Run one isolated v3 fixture. Omit both history arguments for a clean install."""
    if build not in ("stable", "broken", "fixed"):
        raise FabricError("Unknown synthetic build")
    if (history is None) != (parent_sha256 is None):
        raise FabricError("Supply both history and parent_sha256 or neither")
    paths.home.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(dir=paths.home) as tmp:
        private = SimboxPaths(home=Path(tmp))
        if history is not None and parent_sha256 is not None:
            fork = fork_simstate(
                private,
                history,
                name="upgrade",
                parent_sha256=parent_sha256,
                expected_bundle_id=_BUNDLE_ID,
                expected_platform=_PLATFORM,
            )
            ledger = fork.workspace / "files/Documents" / _LEDGER
            expected = (json.dumps(_offline(1), indent=2, sort_keys=True) + "\n").encode()
            try:
                saved = read_bounded_regular_bytes(ledger, 4096)
            except OSError as exc:
                raise FabricError("Cannot read synthetic expense ledger") from exc
            if saved != expected:
                raise FabricError("Expected synthetic v1 offline expenses")
            state = json.loads(saved)
            # Direct v1 -> v3 migration skips v2. The defective migration loses the last write.
            if build == "broken":
                del state["expenses"][state["pending"].pop()]
            state["version"] = 3
        else:
            ledger = private.home / _LEDGER
            state = _offline(3)
        atomic_write_json(ledger, state, mode=0o600)
        service = private.home / "service.sqlite"
        attempts: list[str] = []
        before_retry = None
        if interrupt:
            _sync(ledger, service, attempts, interrupt=True)
            before_retry = _committed(service)
        _sync(ledger, service, attempts)
        _sync(ledger, service, attempts)  # Reconnect once more after the queue drains.
        final = json.loads(read_bounded_regular_bytes(ledger, 4096))
        return SyntheticResult(
            build,
            parent_sha256,
            tuple(sorted(final["expenses"].items())),
            _committed(service),
            tuple(final["pending"]),
            tuple(attempts),
            before_retry,
        )
