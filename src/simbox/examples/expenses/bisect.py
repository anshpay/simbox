"""Locate a synthetic offline expense loss and verify the repair on Linux."""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Callable
from dataclasses import asdict
from decimal import InvalidOperation
from hashlib import sha256
from http.client import HTTPException
from pathlib import Path
from tempfile import TemporaryDirectory

from simbox.core.fs import atomic_write_bytes, read_bounded_regular_bytes
from simbox.errors import SimboxError
from simbox.examples.expenses.compare import EXPECTED, first_difference, read_history
from simbox.examples.expenses.replay import QUEUE, service, sync, upgrade
from simbox.fabric.artifacts import ArtifactStore
from simbox.fabric.regression import Observation, Probe, bisect_regression
from simbox.fabric.regression_worker import RestoredAttempt, restored_runner
from simbox.fabric.simstate import SimstateFixture, create_simstate, load_simstate
from simbox.paths import SimboxPaths

STEPS = ("reconnect", "retry")
ASSERTION = json.dumps(
    {
        "name": "each-expense-synced-once",
        "EUR": {key: str(value) for key, value in EXPECTED.items()},
        "steps": STEPS,
    },
    sort_keys=True,
).encode()


def prepare_checkpoint(destination: Path, source: Path | None, digest: str | None) -> str:
    if source is None and digest is None:
        create_simstate(
            destination,
            name="offline",
            platform="linux",
            bundle_id="org.simbox.expenses",
            files_map={"Documents/pending.json": QUEUE},
            created_at="2026-01-01T00:00:00Z",
        )
        return sha256(destination.read_bytes()).hexdigest()
    if source is None or digest is None:
        raise ValueError("checkpoint and SHA-256 must be supplied together")
    data = read_bounded_regular_bytes(source, 16 * 1024 * 1024)
    if sha256(data).hexdigest() != digest:
        raise ValueError("checkpoint SHA-256 mismatch")

    # Verify the same bytes that the worker will receive, even if the source changes.
    with TemporaryDirectory(dir=destination.parent) as tmp:
        staged = Path(tmp) / "input.simstate"
        atomic_write_bytes(staged, data, mode=0o600)
        state = load_simstate(staged)
        expected = SimstateFixture(
            schema_version=1,
            state_id=state.state_id,
            name="offline",
            platform="linux",
            bundle_id="org.simbox.expenses",
            created_at=state.created_at,
            simbox_version=state.simbox_version,
            redacted=True,
            member_hashes={"files/Documents/pending.json": sha256(QUEUE).hexdigest()},
        )
        if state != expected:
            raise ValueError("unexpected offline expense checkpoint")
        staged.replace(destination)
    return digest


def run(
    root: Path,
    *,
    checkpoint: Path | None = None,
    checkpoint_sha256: str | None = None,
    migrate: Callable[[Path, str], None] = upgrade,
) -> dict[str, object]:
    start = time.monotonic()
    local = root / "offline.simstate"
    parent = prepare_checkpoint(local, checkpoint, checkpoint_sha256)
    assertion = sha256(ASSERTION).hexdigest()
    store = ArtifactStore(SimboxPaths(root))
    artifacts = {}
    history = []
    for number, migration in enumerate(("stable", "stable", "broken", "broken", "fixed"), 1):
        revision = sha256(f"expense-fixture-{number}".encode()).hexdigest()
        build = json.dumps({"revision": revision, "migration": migration}).encode()
        source = root / "build.json"
        atomic_write_bytes(source, build, mode=0o600)
        artifacts[revision] = store.put(source).artifact_id
        history.append((revision, sha256(build).hexdigest()))

    attempts: list[dict[str, object]] = []

    def execute(attempt: RestoredAttempt) -> Observation:
        probe = attempt.inputs
        spec = json.loads(attempt.build)
        queue = attempt.state_dir / "files/Documents/pending.json"
        if (
            spec["revision"] != probe.revision
            or attempt.assertion != ASSERTION
            or queue.read_bytes() != QUEUE
        ):
            raise ValueError("unexpected fixture")
        steps = {}
        with service() as port:
            if read_history(port):
                raise ValueError("dirty service")
            migrate(queue, spec["migration"])
            for step in STEPS:
                if time.monotonic() >= attempt.deadline:
                    raise TimeoutError
                sync(port, queue)
                rows = read_history(port)
                steps[step] = {key: list(map(str, values)) for key, values in rows.items()}
                diff = first_difference(rows)
                if diff:
                    break
        attempts.append(
            {
                "revision": probe.revision,
                "migration": spec["migration"],
                "steps": steps,
                "difference": diff,
                "last_step": step,
                "elapsed_seconds": time.monotonic() - start,
            }
        )
        return Observation(probe, "fail" if diff else "pass")

    runner = restored_runner(
        store, "offline-expenses", artifacts, execute, checkpoint=local, assertion=ASSERTION
    )
    search = bisect_regression(
        tuple(history[:-1]), checkpoint_sha256=parent, assertion_sha256=assertion, run=runner
    )
    fixed = Probe(*history[-1], parent, assertion)
    repairs = [runner(fixed) for _ in range(2)]
    missing = {"id": "e-lunch", "reason": "missing", "expected_count": 1, "observed_count": 0}
    failures = [row for row in attempts if row["difference"]]
    ok = (
        search.status == "exact"
        and search.last_pass == history[1][0]
        and search.first_fail == history[2][0]
        and len(failures) == 4
        and all(
            row["difference"] == missing and row["last_step"] == "reconnect" for row in failures
        )
        and repairs == [Observation(fixed, "pass")] * 2
        and sha256(local.read_bytes()).hexdigest() == parent
    )
    return {
        "schema_version": 1,
        "ok": ok,
        "evidence": "synthetic-linux-loopback-http",
        "history": [rev for rev, _ in history[:-1]],
        "search": asdict(search),
        "fix": [asdict(obs) for obs in repairs],
        "attempts": attempts,
        "first_failure_seconds": failures[0]["elapsed_seconds"] if failures else None,
        "verified_fix_seconds": time.monotonic() - start if ok else None,
    }


def main(argv: list[str] | None = None, *, prog: str | None = None) -> int:
    parser = argparse.ArgumentParser(prog=prog, description=__doc__)
    parser.add_argument("--checkpoint", type=Path)
    parser.add_argument("--checkpoint-sha256")
    args = parser.parse_args(argv)
    try:
        home = SimboxPaths().home
        home.mkdir(mode=0o700, parents=True, exist_ok=True)
        with TemporaryDirectory(dir=home) as tmp:
            report = run(
                Path(tmp), checkpoint=args.checkpoint, checkpoint_sha256=args.checkpoint_sha256
            )
    except (
        SimboxError,
        OSError,
        HTTPException,
        ValueError,
        InvalidOperation,
        RecursionError,
    ) as exc:
        json.dump(
            {
                "ok": False,
                "type": type(exc).__name__,
                "error": str(exc),
                "status": "incomplete",
            },
            sys.stdout,
        )
        return 2
    json.dump(report, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")
    return 0 if report["ok"] else 1
