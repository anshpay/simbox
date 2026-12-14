"""Check a candidate against independently observed review data before transferring work."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any, NoReturn

MAX_BYTES = 1024 * 1024
SURFACES = ("inline", "body", "outside_diff", "resolved_replies", "overflow")
CHECKS = {"ci", "review", "independent", "infra", "stack"}
FIELDS = {
    "pr",
    "base_branch",
    "base",
    "head",
    "revision",
    "owner",
    "review_ref",
    "report_sha256",
    "unresolved_threads",
    "risks",
    "coverage",
    "checks",
    "findings",
}
REVIEW = re.compile(
    r"review-[1-9][0-9]*/reply-(?:none|[1-9][0-9]*)/overflow-(?:none|[1-9][0-9]*)"
    r"(?:/edits-[a-f0-9]{64})?"
)
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip()) and value.isprintable()


def _evidence(value: object) -> bool:
    return isinstance(value, str) and _text(value) and value.strip().casefold() != "none"


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    data: dict[str, Any] = {}
    for key, value in pairs:
        if key in data:
            raise ValueError(f"Duplicate JSON key {key!r}")
        data[key] = value
    return data


def _invalid_number(value: str) -> NoReturn:
    raise ValueError(f"Unexpected number {value!r}")


def read_record(path: Path) -> object:
    """Bound both the read and the allocation, including when a writer races the check."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
            raise ValueError("Expected a regular file up to 1 MiB")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(MAX_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > MAX_BYTES:
        raise ValueError("Record exceeds 1 MiB")
    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_unique,
        parse_constant=_invalid_number,
        parse_float=_invalid_number,
    )


def scope(record: dict[str, Any]) -> str:
    """Receipts and publication counters may advance without changing the reviewed facts."""
    facts = {k: v for k, v in record.items() if k not in ("checks", "revision")}
    payload = json.dumps(facts, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def _findings(items: object, expected: str, head: str) -> list[str]:
    if not isinstance(items, list):
        return ["Missing findings list"]
    ids = [] if expected == "none" else expected.split(",")
    if any(not ID.fullmatch(i) or i == "none" for i in ids) or len(ids) != len(set(ids)):
        return ["Invalid or duplicate expected finding IDs"]
    errors: list[str] = []
    seen: set[str] = set()
    for index, item in enumerate(items):
        if not isinstance(item, dict) or not _text(item.get("id")):
            errors.append(f"Invalid finding at index {index}")
            continue
        key = item["id"]
        if key in seen:
            errors.append(f"Duplicate finding {key}")
        seen.add(key)
        if item.keys() - {"id", "head", "status", "evidence", "reason"}:
            errors.append(f"Unknown fields in finding {key}")
        if not _evidence(item.get("evidence")) or item.get("head") != head:
            errors.append(f"{key} needs evidence on this head")
        if item.get("status") == "withdrawn":
            if not _evidence(item.get("reason")):
                errors.append(f"{key} needs a withdrawal reason")
        elif item.get("status") != "verified":
            errors.append(f"{key} needs verification on the candidate")
    if set(ids) != seen:
        errors.append(f"Finding IDs differ from review: {sorted(set(ids) ^ seen)}")
    return errors


def _passes(record: dict[str, Any], stage: str) -> list[str]:
    checks = record.get("checks")
    if not isinstance(checks, dict):
        return ["Missing checks"]
    required = ["ci", "review", "independent"]
    if stage == "final":
        required.extend(("infra", "stack"))
    digest = scope(record)
    errors: list[str] = []
    owners = {str(record.get("owner")).strip().casefold()}
    for name in required:
        receipt = checks.get(name)
        if (
            not isinstance(receipt, dict)
            or receipt.keys() != {"check", "scope", "by", "result", "evidence"}
            or receipt.get("check") != name
            or receipt.get("scope") != digest
            or receipt.get("result") != "pass"
            or not _evidence(receipt.get("by"))
            or not _evidence(receipt.get("evidence"))
        ):
            errors.append(f"Missing or stale {name} pass")
            continue
        if name in ("independent", "infra"):
            signer = receipt["by"].strip().casefold()
            if signer in owners:
                errors.append(f"{name} needs a separate verifier")
            owners.add(signer)
    return errors


def check(
    record: object,
    pr: int,
    base: str,
    head: str,
    stage: str,
    review_ref: str,
    *,
    base_branch: str,
    report_sha256: str,
    findings: str,
    unresolved: int,
) -> list[str]:
    """Check scope before collecting receipts, then validate each stage independently."""
    if not isinstance(record, dict):
        return ["Expected a JSON object"]
    errors: list[str] = []
    if record.keys() != FIELDS:
        errors.append("Missing or unknown candidate fields")
    checks = record.get("checks")
    if not isinstance(checks, dict) or checks.keys() - CHECKS:
        errors.append("Missing checks or unknown check names")
    if (
        not re.fullmatch("[a-f0-9]{64}", report_sha256)
        or record.get("report_sha256") != report_sha256
    ):
        errors.append("Missing or stale independent report digest")
    if stage not in ("scope", "infra", "final"):
        errors.append("Invalid handoff stage")
    if type(record.get("pr")) is not int or pr < 1 or record.get("pr") != pr:
        errors.append("PR mismatch")
    if not _text(base_branch) or record.get("base_branch") != base_branch:
        errors.append("Missing or stale base branch")
    for key, expected in (("base", base), ("head", head)):
        if not re.fullmatch("[0-9a-f]{40}", expected) or record.get(key) != expected:
            errors.append(f"Invalid or stale {key} SHA")
    if base == head:
        errors.append("Base and candidate must differ")
    if not REVIEW.fullmatch(review_ref) or record.get("review_ref") != review_ref:
        errors.append("Invalid or stale review reference")
    if (
        type(record.get("unresolved_threads")) is not int
        or record.get("unresolved_threads") != 0
        or unresolved != 0
    ):
        errors.append("Confirm zero unresolved review threads")
    revision = record.get("revision")
    if type(revision) is not int or revision < 1 or not _evidence(record.get("owner")):
        errors.append("Missing owner or positive revision")
    risks = record.get("risks")
    if not isinstance(risks, list) or not risks or not all(map(_evidence, risks)):
        errors.append("Specify the risk scenarios to verify")
    coverage = record.get("coverage")
    if isinstance(coverage, dict) and coverage.keys() - set(SURFACES):
        errors.append("Unknown review surface")
    for surface in SURFACES:
        if not isinstance(coverage, dict) or not _text(coverage.get(surface)):
            errors.append(f"Missing review evidence for {surface}")
    errors.extend(_findings(record.get("findings"), findings, head))
    if stage != "scope":
        errors.extend(_passes(record, stage))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("record", type=Path)
    parser.add_argument("--pr", required=True, type=int)
    parser.add_argument("--base-branch", required=True)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--review-ref", required=True, help="Current review and reply identifiers")
    parser.add_argument("--report-sha256", required=True, help="SHA-256 of the independent report")
    parser.add_argument("--findings", required=True, help="Comma-separated review IDs or 'none'")
    parser.add_argument("--unresolved", required=True, type=int)
    parser.add_argument("--stage", required=True, choices=["scope", "infra", "final"])
    options = [arg.partition("=")[0] for arg in sys.argv[1:] if arg.startswith("--")]
    if len(set(options)) != len(options):
        parser.error("Supply each observation only once")
    args = parser.parse_args()
    try:
        data = read_record(args.record)
        errors = check(
            data,
            args.pr,
            args.base,
            args.head,
            args.stage,
            args.review_ref,
            base_branch=args.base_branch,
            report_sha256=args.report_sha256,
            findings=args.findings,
            unresolved=args.unresolved,
        )
        if errors:
            sys.stderr.write("\n".join(errors) + "\n")
            return 1
        if args.stage == "scope" and isinstance(data, dict):
            sys.stdout.write(scope(data) + "\n")
        else:
            sys.stdout.write(f"Record matches PR #{args.pr} {args.head} for {args.stage}\n")
        return 0
    except (OSError, ValueError, RecursionError) as exc:
        sys.stderr.write(f"Cannot read handoff: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
