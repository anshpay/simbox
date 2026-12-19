"""Replay a synthetic offline queue against isolated Linux loopback services."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import sys
from decimal import InvalidOperation
from http.client import HTTPException
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.compare_expenses import deadline
from simbox.errors import SimboxError
from simbox.examples.expenses.compare import first_difference, read_history
from simbox.examples.expenses.replay import QUEUE, service, sync, upgrade
from simbox.fabric.simstate import create_simstate, extract_simstate


def replay(queues: dict[str, Path], ports: dict[str, int], candidate: str) -> dict[str, object]:
    if len(set(ports.values())) != 2 or queues["baseline"].samefile(queues["candidate"]):
        raise ValueError("shared fixture")
    for role, path in queues.items():
        if path.read_bytes() != QUEUE or read_history(ports[role]):
            raise ValueError("invalid starting state")

    upgrade(queues["baseline"], "stable")
    upgrade(queues["candidate"], candidate)

    steps: dict[str, object] = {}
    report: dict[str, object] = {
        "schema_version": 1,
        "evidence": "loopback-http",
        "scope": "service-only",
        "queue_sha256": hashlib.sha256(QUEUE).hexdigest(),
        "inputs": {"baseline": "stable", "candidate": candidate, "pending": json.loads(QUEUE)},
        "steps": steps,
        "first_difference": None,
        "ok": True,
    }
    for step in ("reconnect", "retry"):
        observations: dict[str, object] = {}
        steps[step] = observations
        for role, port in ports.items():
            sync(port, queues[role])
            history = read_history(port)
            observations[role] = {key: list(map(str, values)) for key, values in history.items()}
            diff = first_difference(history)
            report[role] = "failed" if diff else "passed"
            if diff and report["ok"]:
                report["ok"] = False
                report["first_difference"] = {
                    "step": step,
                    "service": role,
                    "assertion": "each-expense-synced-once",
                    **diff,
                }
        if not report["ok"]:
            break
    return report


def run(root: Path, candidate: str) -> dict[str, object]:
    checkpoint = root / "parent.simstate"
    create_simstate(
        checkpoint,
        name="offline",
        bundle_id="org.simbox.expenses",
        files_map={"Documents/pending.json": QUEUE},
    )
    queues = {}
    for role in ("baseline", "candidate"):
        extract_simstate(checkpoint, root / role)
        queues[role] = root / role / "files/Documents/pending.json"
    with service() as base, service() as other:
        return replay(queues, {"baseline": base, "candidate": other}, candidate)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", choices=("broken", "fixed"), required=True)
    args = parser.parse_args()
    signal.signal(signal.SIGALRM, deadline)
    try:
        signal.alarm(20)
        home = Path(os.environ.get("SIMBOX_HOME", Path.home() / ".local/share/simbox"))
        home.mkdir(mode=0o700, parents=True, exist_ok=True)
        with TemporaryDirectory(dir=home) as root:
            report = run(Path(root), args.candidate)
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
                "error": "invalid start or incomplete replay",
            },
            sys.stdout,
        )
        return 2
    finally:
        signal.alarm(0)
    json.dump(report, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
