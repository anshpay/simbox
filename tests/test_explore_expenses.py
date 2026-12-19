from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def test_seed_and_reduced_http_replay(tmp_path: Path) -> None:
    tmp_path = tmp_path / "queues"

    def run(code: int, revision: str, *args: str) -> dict[str, object]:
        result = subprocess.run(
            [sys.executable, "-m", "scripts.explore_expenses", "--candidate", revision, *args],
            cwd=Path(__file__).resolve().parents[1],
            env={**os.environ, "PYTHONPATH": "src", "LC_ALL": "C", "SIMBOX_HOME": str(tmp_path)},
            timeout=30,
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == code, result
        assert not list(tmp_path.iterdir())
        return json.loads(result.stdout)

    failure = "reconnect:each-expense-synced-once:e-lunch:missing"
    report = run(1, "broken", "--seed", "1")
    assert report["seed"] == 1
    assert report["original"] == ["save-lunch", "refresh", "upgrade"]
    reduced = ["save-lunch", "upgrade"]
    assert report["minimized"] == reduced
    assert report["uncontrolled_inputs"]
    assert report["probes"] and not report["budget_exhausted"]
    for broken in (report, run(1, "broken", "--order", *reduced)):
        assert broken["failure_id"] == failure
        assert broken["retries"] == [failure] * 5
        assert broken["failure_rate"] == broken["matching_failure_rate"] == 1

    for revision, order in (("fixed", reduced), ("broken", reduced[::-1])):
        control = run(0, revision, "--order", *order)
        assert control["original"] == control["minimized"] == order
        assert control["retries"] == [None] * 5
        assert control["failure_rate"] == 0

    incomplete = run(2, "broken", "--order", "upgrade", "upgrade")
    assert incomplete["ok"] is False
    assert incomplete["status"] == "incomplete"
    assert "events must be unique" in incomplete["error"]

    retries = run(2, "broken", "--seed", "1", "--retries", "0")
    assert retries["ok"] is False
    assert retries["status"] == "incomplete"
    assert "retries must be an integer between 1 and 100" in retries["error"]
