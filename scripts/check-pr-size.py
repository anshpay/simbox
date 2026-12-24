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
    r"(^|/)(tests|docs|__snapshots__)/|(^|/)(\w+_)?tests\.rs$"
    r"|(\.md|\.lock|(^|[/.-])lock\.(json|yaml)|\.snap|\.jsonl)$"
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


def has_exception(body: str) -> bool:
    """Whether the text gives a reason under "## Size exception", outside any code block."""
    body = re.sub(r"<!--.*?(-->|\Z)", "", body, flags=re.DOTALL)
    fence = ""
    inside = False
    for line in body.splitlines():
        marker = re.match(r" {0,3}(`{3,}|~{3,})(.*)", line)
        if fence:
            if marker and marker[1].startswith(fence) and not marker[2].strip():
                fence = ""
        elif marker:
            fence = marker[1]
        elif re.match(r" {0,3}#{1,2}\s", line):
            inside = line.split() == ["##", "Size", "exception"]
        elif inside and re.search(r"\w", line):
            return True
    return False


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
        # The runner obeys "::error::" at the start of a line and "##[error]" anywhere in it.
        names = sorted(added, key=lambda path: -added[path])
        lines += [f"{added[path]:6} {repr(path).replace('#', '?')}" for path in names]
        if has_exception(event["pull_request"]["body"] or ""):
            lines.append("Allowed: its description gives a size exception.")
            failed = False
        else:
            lines.append(
                'Split it, or say why it cannot be split under a "## Size exception" heading.'
            )
    sys.stdout.write("\n".join(lines) + "\n")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
