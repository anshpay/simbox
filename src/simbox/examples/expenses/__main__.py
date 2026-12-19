"""Run synthetic Linux loopback experiments without Git revisions or live installs."""

from __future__ import annotations

import argparse
import sys

from simbox.examples.expenses import bisect, explore, matrix


def main() -> int:
    commands = {"bisect": bisect.main, "explore": explore.main, "matrix": matrix.main}
    parser = argparse.ArgumentParser(prog="python -m simbox.examples.expenses", description=__doc__)
    parser.add_argument("command", choices=commands)
    args = parser.parse_args(sys.argv[1:2])
    return commands[args.command](sys.argv[2:], prog=f"{parser.prog} {args.command}")


if __name__ == "__main__":
    raise SystemExit(main())
