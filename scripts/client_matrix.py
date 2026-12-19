"""Run the shared expense matrix with the checkout's retained clients."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT / "src"))

from simbox.examples.expenses import matrix as runner  # noqa: E402

FIXTURES = ROOT / "examples" / "expense-clients"


def matrix(candidate: str, fixtures: Path = FIXTURES) -> dict[str, object]:
    return runner.matrix(candidate, fixtures)


def main() -> int:
    return runner.main(fixtures=FIXTURES)


if __name__ == "__main__":
    raise SystemExit(main())
