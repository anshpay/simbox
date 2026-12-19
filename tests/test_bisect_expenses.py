from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest


def test_find_and_repair_loss(tmp_path: Path) -> None:
    tmp_path = tmp_path / "experiment"
    result = subprocess.run(
        [sys.executable, "-m", "scripts.bisect_expenses"],
        cwd=Path(__file__).resolve().parents[1],
        env={**os.environ, "PYTHONPATH": "src", "SIMBOX_HOME": str(tmp_path), "LC_ALL": "C"},
        capture_output=True,
        timeout=40,
        check=True,
    )
    assert not list(tmp_path.iterdir())
    report = json.loads(result.stdout)
    assert report["ok"] and report["evidence"] == "synthetic-linux-loopback-http"
    search = report["search"]
    assert search["status"] == "exact"
    assert [search["last_pass"], search["first_fail"]] == report["history"][1:3]
    observations = search["observations"] + report["fix"]
    assert len(observations) == len(report["attempts"]) == 10
    assert len({o["inputs"]["checkpoint_sha256"] for o in observations}) == 1
    assert len({o["inputs"]["assertion_sha256"] for o in observations}) == 1
    assert [o["outcome"] for o in report["fix"]] == ["pass", "pass"]
    for row, obs in zip(report["attempts"], observations, strict=True):
        assert row["revision"] == obs["inputs"]["revision"]
        if row["migration"] == "broken":
            assert obs["outcome"] == "fail"
            assert row["difference"]["id"] == "e-lunch"
            assert row["steps"] == {"reconnect": {"e-coffee": ["4.5"]}}
        else:
            assert obs["outcome"] == "pass"
            assert (
                row["steps"]["reconnect"]
                == row["steps"]["retry"]
                == {"e-coffee": ["4.5"], "e-lunch": ["12.0"]}
            )
    assert 0 < report["first_failure_seconds"] <= report["verified_fix_seconds"]


@pytest.mark.parametrize("fault", ["unavailable", "bad-fix"])
def test_incomplete_proof(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str) -> None:
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1]))
    from scripts import bisect_expenses as experiment
    from scripts.replay_expenses import upgrade

    def faulty_upgrade(path: Path, revision: str) -> None:
        if fault == "unavailable" and revision == "broken":
            raise OSError("offline")
        upgrade(path, "broken" if revision == "fixed" else revision)

    monkeypatch.setattr(experiment, "upgrade", faulty_upgrade)
    report = experiment.run(tmp_path)
    assert not report["ok"] and report["verified_fix_seconds"] is None
    assert report["search"]["status"] == ("exact" if fault == "bad-fix" else "inconclusive")
    assert not list(tmp_path.glob(".regression-*"))


def test_pinned_workers(tmp_path: Path) -> None:
    from hashlib import sha256

    source = tmp_path / "input.simstate"
    # Generate the canonical input in a separate process, outside both worker homes.
    subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; from pathlib import Path; "
            "from scripts.bisect_expenses import prepare_checkpoint; "
            "prepare_checkpoint(Path(sys.argv[1]), None, None)",
            str(source),
        ],
        cwd=Path(__file__).resolve().parents[1],
        env={**os.environ, "PYTHONPATH": "src", "LC_ALL": "C"},
        timeout=10,
        check=True,
    )
    original = source.read_bytes()
    digest = sha256(original).hexdigest()
    reports = []
    for worker in ("first", "second"):
        home = tmp_path / worker
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "scripts.bisect_expenses",
                "--checkpoint",
                str(source),
                "--checkpoint-sha256",
                digest,
            ],
            cwd=Path(__file__).resolve().parents[1],
            env={**os.environ, "PYTHONPATH": "src", "SIMBOX_HOME": str(home), "LC_ALL": "C"},
            capture_output=True,
            timeout=40,
            check=True,
        )
        report = json.loads(result.stdout)
        assert report["ok"] and not list(home.iterdir())
        observations = report["search"]["observations"] + report["fix"]
        assert len(observations) == 10
        assert all(obs["inputs"]["checkpoint_sha256"] == digest for obs in observations)
        reports.append((report["search"], report["fix"]))
    assert reports[0] == reports[1]
    assert source.read_bytes() == original


def test_checkpoint_validation_error_is_reported(tmp_path: Path) -> None:
    source = tmp_path / "input.simstate"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "scripts.bisect_expenses",
            "--checkpoint",
            str(source),
        ],
        cwd=Path(__file__).resolve().parents[1],
        env={**os.environ, "PYTHONPATH": "src", "SIMBOX_HOME": str(tmp_path / "home")},
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 2
    report = json.loads(result.stdout)
    assert report["status"] == "incomplete"
    assert report["error"] == "checkpoint and SHA-256 must be supplied together"


@pytest.mark.parametrize(
    "fault",
    [
        "missing-path",
        "missing-pin",
        "malformed",
        "mismatch",
        "bundle",
        "platform",
        "name",
        "queue",
        "extra",
        "corrupt",
    ],
)
def test_reject_checkpoint_before_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    from hashlib import sha256

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1]))
    from scripts import bisect_expenses as experiment
    from simbox.errors import FabricError

    source = tmp_path / "input.simstate"
    files = {"Documents/pending.json": b"[]" if fault == "queue" else experiment.QUEUE}
    if fault == "extra":
        files["Documents/extra"] = b"extra"
    experiment.create_simstate(
        source,
        name="other" if fault == "name" else "offline",
        platform="ios" if fault == "platform" else "linux",
        bundle_id="org.example.other" if fault == "bundle" else "org.simbox.expenses",
        files_map=files,
    )
    if fault == "corrupt":
        source.write_bytes(b"invalid")
    digest = sha256(source.read_bytes()).hexdigest()
    root = tmp_path / "worker"
    root.mkdir()
    with pytest.raises((ValueError, FabricError)):
        experiment.run(
            root,
            checkpoint=None if fault == "missing-path" else source,
            checkpoint_sha256={"missing-pin": None, "malformed": "bad", "mismatch": "0" * 64}.get(
                fault, digest
            ),
        )
    assert not list(root.iterdir())
