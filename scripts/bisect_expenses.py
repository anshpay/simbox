"""Source entry point for the synthetic expense experiment."""

from __future__ import annotations

from pathlib import Path

from simbox.examples.expenses import bisect
from simbox.examples.expenses.bisect import main
from simbox.examples.expenses.bisect import prepare_checkpoint as prepare_checkpoint
from simbox.examples.expenses.replay import QUEUE as QUEUE
from simbox.examples.expenses.replay import upgrade
from simbox.fabric.simstate import create_simstate as create_simstate


def run(
    root: Path, *, checkpoint: Path | None = None, checkpoint_sha256: str | None = None
) -> dict[str, object]:
    return bisect.run(
        root, checkpoint=checkpoint, checkpoint_sha256=checkpoint_sha256, migrate=upgrade
    )


if __name__ == "__main__":
    raise SystemExit(main())
