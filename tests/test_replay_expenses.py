from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest


def test_regression_and_repair(tmp_path: Path) -> None:
    tmp_path = tmp_path / "replay"
    reports = []
    for revision, code in (("broken", 1), ("fixed", 0)):
        result = subprocess.run(
            [sys.executable, "-m", "scripts.replay_expenses", "--candidate", revision],
            cwd=Path(__file__).resolve().parents[1],
            env={**os.environ, "PYTHONPATH": "src", "LC_ALL": "C", "SIMBOX_HOME": str(tmp_path)},
            timeout=30,
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == code, result
        assert not list(tmp_path.iterdir())
        reports.append(json.loads(result.stdout))
    broken, fixed = reports
    assert broken["queue_sha256"] == fixed["queue_sha256"]
    assert broken["baseline"] == fixed["baseline"] == "passed"
    assert broken["candidate"] == "failed"
    assert broken["first_difference"] == {
        "step": "reconnect",
        "service": "candidate",
        "assertion": "each-expense-synced-once",
        "id": "e-lunch",
        "reason": "missing",
        "expected_count": 1,
        "observed_count": 0,
    }
    assert fixed["ok"] and fixed["first_difference"] is None
    for step in ("reconnect", "retry"):
        for role in ("baseline", "candidate"):
            assert fixed["steps"][step][role] == {"e-coffee": ["4.5"], "e-lunch": ["12.0"]}


@pytest.mark.parametrize("fault", ["unequal", "shared", "dirty"])
def test_reject_before_upgrade_or_sync(
    tmp_path: Path, fault: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1]))
    from scripts.replay_expenses import QUEUE, read_history, replay, service

    queues = {role: tmp_path / role for role in ("baseline", "candidate")}
    queues["baseline"].write_bytes(QUEUE)
    if fault == "shared":
        queues["candidate"].hardlink_to(queues["baseline"])
    else:
        queues["candidate"].write_bytes(b"[]" if fault == "unequal" else QUEUE)
    before = [path.read_bytes() for path in queues.values()]
    with service() as base, service() as other:
        if fault == "dirty":
            from http.client import HTTPConnection

            connection = HTTPConnection("127.0.0.1", other, timeout=3)
            try:
                connection.request("POST", "/expenses", json.dumps(json.loads(QUEUE)[0]))
                assert connection.getresponse().status == 204
            finally:
                connection.close()
        initial = read_history(other)
        with pytest.raises(ValueError, match=r"starting state|shared fixture"):
            replay(queues, {"baseline": base, "candidate": other}, "broken")
        assert read_history(base) == {}
        assert read_history(other) == initial
        assert [path.read_bytes() for path in queues.values()] == before
