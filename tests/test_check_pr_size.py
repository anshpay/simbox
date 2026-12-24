"""Exercise the pull request size limit against a real merge commit."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check-pr-size.py"


def git(repo: Path, *args: str) -> None:
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", *identity, *args], cwd=repo, check=True, timeout=30, capture_output=True)


def write(repo: Path, path: str, lines: int, text: str = "line") -> None:
    (repo / path).parent.mkdir(parents=True, exist_ok=True)
    (repo / path).write_text("".join(f"{text} {n}\n" for n in range(lines)))


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    git(tmp_path, "init", "-q", "-b", "main")
    write(tmp_path, "src/old.py", 900)
    write(tmp_path, "src/gone.py", 900, "gone")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "main")
    git(tmp_path, "checkout", "-qb", "change")
    return tmp_path


def check(repo: Path, body: str | None = None) -> subprocess.CompletedProcess[str]:
    """Merge the change into a main that moved on, as GitHub does, and run the check."""
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "change")
    git(repo, "checkout", "-q", "main")
    write(repo, "src/other_pr.py", 700)
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "another pull request")
    git(repo, "merge", "-q", "--no-ff", "-m", "merge", "change")
    event = repo.parent / f"{repo.name}-event.json"
    event.write_text(json.dumps({"pull_request": {"body": body}}))
    return subprocess.run(
        [sys.executable, str(SCRIPT)],
        cwd=repo,
        env={"PATH": "/usr/bin:/bin:/usr/local/bin", "GITHUB_EVENT_PATH": str(event)},
        capture_output=True,
        text=True,
        timeout=30,
    )


@pytest.mark.parametrize(("lines", "code"), [(500, 0), (501, 1)])
def test_only_more_than_500_added_lines_fail(repo: Path, lines: int, code: int) -> None:
    write(repo, "crates/a/src/new.rs", lines)
    result = check(repo)
    assert result.returncode == code, result.stdout + result.stderr
    assert f"adds {lines} lines" in result.stdout


def test_deletions_moves_and_uncounted_files_are_free(repo: Path) -> None:
    git(repo, "mv", "src/old.py", "src/renamed.py")
    git(repo, "rm", "-q", "src/gone.py")
    for path in (
        "tests/test_a.py",
        "crates/a/tests/a.rs",
        "crates/a/src/tests.rs",
        "crates/a/src/boot_tests.rs",
        "docs/a.html",
        "README.md",
        "Cargo.lock",
        "web/package-lock.json",
        "web/pnpm-lock.yaml",
        "examples/motion/a.jsonl",
    ):
        write(repo, path, 600, path)
    result = check(repo)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "adds 0 lines" in result.stdout


@pytest.mark.parametrize("path", ["deploy/block.yaml", "src/unlock.json"])
def test_names_that_only_end_like_a_lockfile_count(repo: Path, path: str) -> None:
    write(repo, path, 501)
    result = check(repo)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "adds 501 lines" in result.stdout


@pytest.mark.parametrize(
    ("body", "code"),
    [
        ("## Problem\r\nx\r\n## Size exception\r\nOne state machine.\r\n## Proof\r\ny", 0),
        ("## Size exception\n\n## Proof\ny", 1),
        ("## Size exception\n<!-- say why -->\n", 1),
        ("No ## Size exception here", 1),
        ("## Size exception\n  ## Proof\ny", 1),
        ("## Proof\n```\n## Size exception\n```\n", 1),
        ("## Proof\n~~~~md\n```\n## Size exception\nWhy.\n~~~~\n", 1),
        ("## Size exception\n```\n```\n", 1),
        ("## Proof\n```\nx\n```\n## Size exception\nOne state machine.", 0),
    ],
)
def test_an_exception_needs_a_reason(repo: Path, body: str, code: int) -> None:
    write(repo, "src/new.py", 501)
    assert check(repo, body).returncode == code


def test_text_from_the_pull_request_cannot_give_the_runner_commands(repo: Path) -> None:
    write(repo, "src/a\n::warning::name###[warning].py", 501)
    result = check(repo, "## Size exception\nWhy.\n::warning::reason")
    assert result.returncode == 0, result.stdout + result.stderr
    assert not [line for line in result.stdout.splitlines() if line.lstrip().startswith("::")]
    assert "##[" not in result.stdout
