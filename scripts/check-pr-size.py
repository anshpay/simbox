"""Fail a pull request that adds more than 500 lines of product code without saying why."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

LIMIT = 500
# Tests, documentation, lockfiles, snapshots and recorded sample data do not count.
NOT_PRODUCT = re.compile(
    r"(^|/)(tests|docs|__snapshots__)/|(^|/)tests\.rs$"
    r"|(\.md|\.lock|lock\.json|lock\.yaml|\.snap|\.jsonl)$"
)


def added_lines(numstat: str) -> dict[str, int]:
    """Added product lines per file, from `git diff --numstat -z -M`."""
    added = {}
    fields = iter(numstat.split("\0"))
    for record in filter(None, fields):
        plus, _, path = record.split("\t", 2)
        if not path:  # A renamed file: its old and new paths follow.
            next(fields)
            path = next(fields)
        if plus not in ("-", "0") and not NOT_PRODUCT.search(path):  # "-" is a binary file.
            added[path] = int(plus)
    return added


def exception_reason(body: str) -> str:
    """The text under "## Size exception", or "" if there is none."""
    body = re.sub(r"<!--.*?(-->|\Z)", "", body.replace("\r\n", "\n"), flags=re.DOTALL)
    found = re.search(
        r"^## Size exception[ \t]*$(.*?)(?=^#{1,2} |\Z)", body, re.MULTILINE | re.DOTALL
    )
    return found[1].strip() if found else ""


def main() -> int:
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    # HEAD is the pull request merged into main, so its first parent is the main it is compared to.
    diff = subprocess.run(
        [shutil.which("git") or "/usr/bin/git", "diff", "--numstat", "-z", "-M", "HEAD^1", "HEAD"],
        capture_output=True,
        check=True,
        text=True,
        timeout=60,
    )
    added = added_lines(diff.stdout)
    total = sum(added.values())
    lines = [f"This pull request adds {total} lines of product code. The limit is {LIMIT}."]
    failed = total > LIMIT
    if failed:
        lines += [f"{n:6} {path}" for path, n in sorted(added.items(), key=lambda item: -item[1])]
        if reason := exception_reason(event["pull_request"]["body"] or ""):
            lines.append(f"Allowed by its size exception: {reason}")
            failed = False
        else:
            lines.append(
                'Split it, or say why it cannot be split under a "## Size exception" heading.'
            )
    sys.stdout.write("\n".join(lines) + "\n")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
