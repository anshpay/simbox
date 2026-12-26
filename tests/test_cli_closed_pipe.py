from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.parametrize("unbuffered", [False, True], ids=["buffered", "unbuffered"])
@pytest.mark.parametrize(
    "args",
    [
        (),
        ("--help",),
        ("vm", "--help"),
        ("help", "status"),
        ("fabric", "--help"),
        ("--version",),
        ("version",),
        ("-v", "--version"),
    ],
)
def test_cli_closed_stdout_pipe_exits_141_without_stderr(
    args: tuple[str, ...], unbuffered: bool
) -> None:
    """A consumer that closes stdout must not trigger Python's shutdown warning."""
    repo_root = Path(__file__).resolve().parents[1]
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    env = {**os.environ, "PYTHONPATH": str(repo_root / "src")}
    if unbuffered:
        env["PYTHONUNBUFFERED"] = "1"
    else:
        env.pop("PYTHONUNBUFFERED", None)
    try:
        proc = subprocess.Popen(
            [sys.executable, "-m", "simbox", *args],
            cwd=repo_root,
            env=env,
            stdout=write_fd,
            stderr=subprocess.PIPE,
            close_fds=True,
        )
    finally:
        os.close(write_fd)
    _, stderr = proc.communicate(timeout=10)
    assert proc.returncode == 141
    assert stderr == b""


@pytest.mark.skipif(not Path("/dev/full").is_char_device(), reason="requires /dev/full")
@pytest.mark.parametrize("unbuffered", [False, True], ids=["buffered", "unbuffered"])
@pytest.mark.parametrize(
    "args",
    [
        (),
        ("--help",),
        ("fabric", "--help"),
        ("help", "status"),
        ("--json", "help"),
        ("--version",),
        ("version",),
    ],
)
def test_cli_full_stdout_reports_one_error(args: tuple[str, ...], unbuffered: bool) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    env = {**os.environ, "PYTHONPATH": str(repo_root / "src"), "LC_ALL": "C"}
    env["PYTHONUNBUFFERED"] = "1" if unbuffered else ""
    with Path("/dev/full").open("wb") as full:
        proc = subprocess.run(
            [sys.executable, "-m", "simbox", *args],
            cwd=repo_root,
            env=env,
            stdout=full,
            stderr=subprocess.PIPE,
            timeout=10,
            check=False,
        )
    assert proc.returncode == 1
    assert proc.stderr.startswith(b"error: ")
    assert b"No space left on device" in proc.stderr
    assert len(proc.stderr.splitlines()) == 1
