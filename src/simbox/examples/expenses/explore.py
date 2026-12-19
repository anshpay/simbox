"""Explore offline saves across a synthetic queue migration on Linux."""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict
from decimal import InvalidOperation
from http.client import HTTPException
from pathlib import Path
from tempfile import TemporaryDirectory

from simbox.core.fs import atomic_write_text
from simbox.errors import SimboxError
from simbox.examples.expenses.compare import first_difference, read_history
from simbox.examples.expenses.replay import QUEUE, service, sync, upgrade
from simbox.fabric.exploration import OrderingFixture, shrink_failure_order

FIXTURE = OrderingFixture(("upgrade", "save-lunch", "refresh"))
UNCONTROLLED = ("loopback port allocation", "host scheduling", "filesystem and HTTP latency")


def save_lunch(path: Path) -> None:
    state = json.loads(path.read_bytes())
    pending = state if isinstance(state, list) else state["pending"]
    pending.append(json.loads(QUEUE)[1])
    atomic_write_text(path, json.dumps(state))


def evaluate(order: tuple[str, ...], revision: str) -> str | None:
    home = Path(os.environ.get("SIMBOX_HOME", Path.home() / ".local/share/simbox"))
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    with TemporaryDirectory(dir=home) as root, service() as port:
        path = Path(root) / "pending.json"
        atomic_write_text(path, json.dumps(json.loads(QUEUE)[:1]))
        for event in order:
            if event == "upgrade":
                upgrade(path, revision)
            elif event == "save-lunch":
                save_lunch(path)
            elif event == "refresh":
                if read_history(port):
                    raise ValueError("unexpected records before reconnect")
            else:
                raise ValueError("unknown event")

        # Deletion probes still owe both purchases. Without a candidate
        # migration, wrap the old queue using the stable sync format.
        if "upgrade" not in order:
            upgrade(path, "stable")
        if "save-lunch" not in order:
            save_lunch(path)
        for step in ("reconnect", "retry"):
            sync(port, path)
            diff = first_difference(read_history(port))
            if diff:
                return f"{step}:each-expense-synced-once:{diff['id']}:{diff['reason']}"
    return None


def main(argv: list[str] | None = None, *, prog: str | None = None) -> int:
    parser = argparse.ArgumentParser(prog=prog, description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--seed", type=int)
    source.add_argument("--order", nargs="+", choices=FIXTURE.events)
    parser.add_argument("--candidate", choices=("broken", "fixed"), required=True)
    parser.add_argument("--retries", type=int, default=5)
    args = parser.parse_args(argv)
    try:
        fixture = OrderingFixture(tuple(args.order)) if args.order else FIXTURE
        report = shrink_failure_order(
            fixture,
            args.seed,
            lambda order: evaluate(order, args.candidate),
            retries=args.retries,
            uncontrolled_inputs=UNCONTROLLED,
        )
    except (SimboxError, OSError, HTTPException, ValueError, InvalidOperation) as exc:
        sys.stdout.write(
            json.dumps(
                {
                    "ok": False,
                    "error": str(exc),
                    "type": type(exc).__name__,
                    "status": "incomplete",
                }
            )
            + "\n"
        )
        return 2
    sys.stdout.write(
        json.dumps(
            {
                **asdict(report),
                "candidate": args.candidate,
                "scope": "loopback-http-service-only",
                "failure_rate": report.failure_rate,
                "matching_failure_rate": report.matching_failure_rate,
            }
        )
    )
    sys.stdout.write("\n")
    return int(report.failure_id is not None or report.failure_rate > 0)
