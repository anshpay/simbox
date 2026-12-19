"""Compare two disposable offline-expenses services after reconnect or retry."""

from __future__ import annotations

import argparse
import json
import signal
import sys
from decimal import InvalidOperation
from http.client import HTTPException
from pathlib import Path
from types import FrameType

# Keep the checkout command usable without installing Simbox.
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from simbox.examples.expenses.compare import EXPECTED as EXPECTED
from simbox.examples.expenses.compare import first_difference, read_history


def deadline(signum: int, frame: FrameType | None) -> None:
    raise TimeoutError


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=int, required=True, metavar="PORT")
    parser.add_argument("--candidate", type=int, required=True, metavar="PORT")
    parser.add_argument("--step", choices=("reconnect", "retry"), default="reconnect")
    args = parser.parse_args()
    ports = {"baseline": args.baseline, "candidate": args.candidate}
    if len(set(ports.values())) != 2 or not all(1 <= p <= 65535 for p in ports.values()):
        parser.error("use distinct loopback ports in 1..65535")

    report: dict[str, object] = {
        "schema_version": 1,
        "step": args.step,
        "evidence": "loopback-http",
        "first_difference": None,
    }
    signal.signal(signal.SIGALRM, deadline)
    for role, port in ports.items():
        try:
            signal.alarm(5)
            history = read_history(port)
        except (OSError, HTTPException, ValueError, InvalidOperation, RecursionError):
            json.dump(
                {"ok": False, "error": "unavailable or invalid history", "service": role},
                sys.stdout,
            )
            return 2
        finally:
            signal.alarm(0)
        diff = first_difference(history)
        report[role] = "failed" if diff else "passed"
        if diff and report["first_difference"] is None:
            report["first_difference"] = {"service": role, **diff}
    report["ok"] = report["first_difference"] is None
    json.dump(report, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
