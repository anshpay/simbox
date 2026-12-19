"""Run with the installed wheel's isolated Python interpreter."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from simbox.examples.expenses import matrix
from simbox.examples.expenses.bisect import prepare_checkpoint


def main() -> None:
    with TemporaryDirectory() as directory:
        root = Path(directory)
        home = root / "worker"
        checkpoint = root / "offline.simstate"
        digest = prepare_checkpoint(checkpoint, None, None)
        original = checkpoint.read_bytes()

        def run(code: int, *args: str) -> dict[str, object]:
            result = subprocess.run(
                [sys.executable, "-I", "-m", "simbox.examples.expenses", *args],
                cwd=root,
                env={"SIMBOX_HOME": str(home), "LC_ALL": "C", "TMPDIR": str(root)},
                capture_output=True,
                timeout=40,
                check=False,
            )
            assert result.returncode == code, result
            assert not list(home.iterdir())
            return json.loads(result.stdout)

        reduced = ["save-lunch", "upgrade"]
        failure = run(1, "explore", "--candidate", "broken", "--seed", "1")
        assert failure["original"] == ["save-lunch", "refresh", "upgrade"]
        assert failure["minimized"] == reduced
        for candidate, code in (("broken", 1), ("fixed", 0)):
            replay = run(code, "explore", "--candidate", candidate, "--order", *reduced)
            assert replay["failure_rate"] == code
            assert replay["retries"] == [failure["failure_id"] if code else None] * 5

            contracts = run(code, "matrix", "--candidate", candidate)
            assert contracts["ok"] is (code == 0)
            assert contracts["comparison"]["open-expense"] == {
                "101": "affected" if code else "unaffected",
                "202": "unaffected",
            }

        fixtures = root / "clients"
        fixtures.mkdir()
        current = (matrix.FIXTURES / "202.json").read_bytes()
        (fixtures / "202.json").write_bytes(current)
        partial = ("matrix", "--candidate", "fixed", "--fixtures", str(fixtures))
        assert run(1, *partial)["comparison"]["open-expense"]["101"] == "untested"
        (fixtures / "101.json").write_bytes(current)
        assert run(2, *partial)["ok"] is False

        pinned = ("bisect", "--checkpoint", str(checkpoint), "--checkpoint-sha256", digest)
        report = run(0, *pinned)
        assert report["ok"] and report["search"]["status"] == "exact"
        assert [row["outcome"] for row in report["fix"]] == ["pass", "pass"]
        for row in report["search"]["observations"] + report["fix"]:
            assert row["inputs"]["checkpoint_sha256"] == digest
        assert checkpoint.read_bytes() == original
        checkpoint.write_bytes(original + b"x")
        assert run(2, *pinned)["ok"] is False


if __name__ == "__main__":
    main()
