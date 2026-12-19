"""Source entry point for the synthetic expense experiment."""

from __future__ import annotations

from simbox.examples.expenses.explore import FIXTURE as FIXTURE
from simbox.examples.expenses.explore import UNCONTROLLED as UNCONTROLLED
from simbox.examples.expenses.explore import evaluate as evaluate
from simbox.examples.expenses.explore import main
from simbox.examples.expenses.explore import save_lunch as save_lunch

if __name__ == "__main__":
    raise SystemExit(main())
