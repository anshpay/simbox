"""Compare broken and repaired driver reconnects after a lost refund response."""

from __future__ import annotations

import argparse
import json
import sys
from http.client import HTTPException

from simbox.errors import SimboxError
from simbox.examples.cancellation.scenario import compare


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--unavailable",
        action="store_true",
        help="simulate unavailable refund lookup after restart",
    )
    parser.add_argument(
        "--processes",
        action="store_true",
        help="run each synthetic client in its own local process",
    )
    args = parser.parse_args()
    try:
        result = compare(unavailable=args.unavailable, processes=args.processes)
    except (SimboxError, HTTPException, OSError, ValueError) as exc:
        result = {"ok": False, "type": type(exc).__name__, "error": "Cancellation run incomplete."}
    sys.stdout.write(json.dumps(result, sort_keys=True) + "\n")
    return 2 if "error" in result else int(not result["ok"])


if __name__ == "__main__":
    raise SystemExit(main())
