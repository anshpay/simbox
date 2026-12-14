"""Validate an operator-supplied review record before requesting infra or final sign-off."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    data: dict[str, Any] = {}
    for key, value in pairs:
        if key in data:
            raise ValueError(f"Duplicate JSON key {key!r}")
        data[key] = value
    return data


def check(record: object, pr: int, base: str, head: str, stage: str, review_ref: str) -> list[str]:
    """Return unmet conditions. The caller supplies the independently observed PR and SHAs."""
    if not isinstance(record, dict):
        return ["Expected a JSON object"]
    errors: list[str] = []
    if stage not in ("infra", "final"):
        errors.append("Invalid handoff stage")
    if type(record.get("pr")) is not int or pr < 1 or record.get("pr") != pr:
        errors.append("PR mismatch")
    for key, expected in (("base", base), ("head", head)):
        if not re.fullmatch("[0-9a-f]{40}", expected) or record.get(key) != expected:
            errors.append(f"Invalid or stale {key} SHA")
    if not _text(review_ref) or record.get("review_ref") != review_ref:
        errors.append("Missing or stale review reference")
    revision = record.get("revision")
    if type(revision) is not int or revision < 1 or not _text(record.get("owner")):
        errors.append("Missing owner or positive revision")
    risks = record.get("risks")
    if not isinstance(risks, list) or not risks or not all(map(_text, risks)):
        errors.append("Specify the risk scenarios to verify")
    coverage = record.get("coverage")
    for surface in ("inline", "body", "overflow"):
        if not isinstance(coverage, dict) or not _text(coverage.get(surface)):
            errors.append(f"Missing review evidence for {surface}")
    checks = record.get("checks")
    required = ["ci", "review", "independent"]
    if stage == "final":
        required.append("infra")
    for name in required:
        if not isinstance(checks, dict) or checks.get(name) != head:
            errors.append(f"Missing or stale {name} pass")
    findings = record.get("findings")
    if not isinstance(findings, list):
        return [*errors, "Missing findings list"]
    seen: set[str] = set()
    for index, item in enumerate(findings):
        if not isinstance(item, dict) or not _text(item.get("id")):
            errors.append(f"Invalid finding at index {index}")
            continue
        key = item["id"].strip()
        if key in seen:
            errors.append(f"Duplicate finding {key}")
        seen.add(key)
        if not _text(item.get("evidence")):
            errors.append(f"{key} has no evidence")
        if item.get("status") == "withdrawn":
            continue
        if item.get("status") != "verified" or item.get("head") != head:
            errors.append(f"{key} needs verification on the candidate")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("--pr", required=True, type=int)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--review-ref", required=True, help="Current review and reply identifiers")
    parser.add_argument("--stage", required=True, choices=["infra", "final"])
    args = parser.parse_args()
    try:
        data = json.loads(args.record.read_text(encoding="utf-8"), object_pairs_hook=_unique)
    except (OSError, ValueError, RecursionError) as exc:
        sys.stderr.write(f"Cannot read handoff: {exc}\n")
        return 2
    errors = check(data, args.pr, args.base, args.head, args.stage, args.review_ref)
    if errors:
        sys.stderr.write("\n".join(errors) + "\n")
        return 1
    sys.stdout.write(f"Record matches PR #{args.pr} {args.head} for {args.stage}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
