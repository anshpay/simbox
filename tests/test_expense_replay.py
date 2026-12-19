"""Check real JVM sync decisions against the loopback expense store."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "examples/offline-expenses"
pytestmark = pytest.mark.skipif(
    not (shutil.which("java") and shutil.which("javac")), reason="requires JDK 17"
)


def replay(home: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(ROOT / "replay.py"), *args],
        env={**os.environ, "SIMBOX_HOME": str(home), "LC_ALL": "C"},
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )


@pytest.mark.parametrize("candidate", ["broken", "fixed"])
def test_retry_compatibility(tmp_path: Path, candidate: str) -> None:
    result = replay(tmp_path, "--candidate", candidate)
    assert result.returncode == int(candidate == "broken"), result.stderr
    rows = json.loads(result.stdout)
    assert len(rows) == 8
    assert {(r["build"], r["api"], r["workflow"]): r["status"] for r in rows} == {
        (build, api, workflow): "fail"
        if (build, api, workflow) == ("v1", "broken", "retry")
        else "pass"
        for build in ("v1", "v2")
        for api in ("stable", candidate)
        for workflow in ("create", "retry")
    }


def test_missing_and_modified_build(tmp_path: Path) -> None:
    shutil.copytree(ROOT / "v2", tmp_path / "v2")
    args = ("--candidate", "fixed", "--builds", str(tmp_path))
    result = replay(tmp_path, *args)
    assert result.returncode == 1, result.stderr
    rows = json.loads(result.stdout)
    assert len(rows) == 8
    for row in rows:
        if row["build"] == "v1":
            assert (row["status"], row["reason"]) == ("untested", "missing-build")
        else:
            assert row["status"] == "pass"
    (tmp_path / "v2/ExpenseClient.java").write_text("changed")
    result = replay(tmp_path, *args)
    assert result.returncode == 2
    assert "digest mismatch" in result.stderr
