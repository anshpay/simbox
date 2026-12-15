"""Exercise the handoff check without Git, the forge, or a running agent."""

from __future__ import annotations

import json
import os
import runpy
import sys
from pathlib import Path
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check-handoff.py"
MODULE = runpy.run_path(str(SCRIPT))

REVIEW = "review-42/reply-51/overflow-none"
HEAD = "a" * 40
BASE = "b" * 40
REPORT = "c" * 64


@pytest.fixture
def record() -> dict[str, Any]:
    data: dict[str, Any] = {
        "pr": 66,
        "base_branch": "parent",
        "unresolved_threads": 0,
        "review_ref": REVIEW,
        "base": BASE,
        "report_sha256": REPORT,
        "head": HEAD,
        "owner": "builder",
        "revision": 2,
        "coverage": {k: "checked r1" for k in MODULE["SURFACES"]},
        "checks": {},
        "risks": ["immediate reboot"],
        "findings": [
            {"id": "F1", "status": "verified", "evidence": "replay A", "head": HEAD},
            {
                "id": "F2",
                "status": "withdrawn",
                "head": HEAD,
                "reason": "incorrect fixture",
                "evidence": "fixture replaced listing",
            },
        ],
    }

    for name in ("ci", "review", "independent", "stack"):
        data["checks"][name] = receipt(data, name)
    return data


def receipt(data: dict[str, Any], name: str) -> dict[str, str]:
    return {
        "check": name,
        "by": name,
        "result": "pass",
        "scope": MODULE["scope"](data),
        "evidence": "report-42",
    }


def check(
    data: object,
    pr: int = 66,
    base: str = BASE,
    head: str = HEAD,
    stage: str = "infra",
    review: str = REVIEW,
    *,
    branch: str = "parent",
    report: str = REPORT,
    findings: str = "F1,F2",
    unresolved: int = 0,
) -> list[str]:
    errors: list[str] = MODULE["check"](
        data,
        pr,
        base,
        head,
        stage,
        review,
        base_branch=branch,
        report_sha256=report,
        findings=findings,
        unresolved=unresolved,
    )
    return errors


def test_final_requires_fresh_live_result(record: dict[str, Any]) -> None:
    assert not check(record, 66, BASE, HEAD, "infra", REVIEW)
    assert check(record, 66, BASE, HEAD, "final", REVIEW)
    record["checks"]["infra"] = receipt(record, "infra")
    assert not check(record, 66, BASE, HEAD, "final", REVIEW)
    record["checks"]["infra"] = BASE
    assert check(record, 66, BASE, HEAD, "final", REVIEW)


@pytest.mark.parametrize("key", ["ci", "independent", "review"])
def test_reject_stale_check(record: dict[str, Any], key: str) -> None:
    record["checks"][key] = BASE
    assert check(record, 66, BASE, HEAD, "infra", REVIEW)


@pytest.mark.parametrize("status", ["confirmed", "assigned", "fixed", "unknown", "deferred"])
def test_no_unverified_findings(record: dict[str, Any], status: str) -> None:
    record["findings"][0]["status"] = status
    assert check(record, 66, BASE, HEAD, "scope", REVIEW)


@pytest.mark.parametrize(
    "key",
    [
        "base",
        "head",
        "owner",
        "revision",
        "risks",
        "review_ref",
        "coverage",
        "checks",
        "findings",
        "pr",
    ],
)
def test_incomplete_handoff(record: dict[str, Any], key: str) -> None:
    del record[key]
    assert check(record, 66, BASE, HEAD, "infra", REVIEW)


def test_recheck_on_change(record: dict[str, Any]) -> None:
    assert check(record, 65, BASE, HEAD, "infra", REVIEW)
    assert check(record, 66, HEAD, HEAD, "infra", REVIEW)
    assert check(record, 66, BASE, BASE, "infra", REVIEW)
    record["findings"][0]["head"] = BASE
    assert check(record, 66, BASE, HEAD, "infra", REVIEW)
    record["findings"] = []
    record["coverage"]["inline"] = ""
    assert check(record, 66, BASE, HEAD, "infra", REVIEW)


def test_deduplicate_and_validate_evidence(record: dict[str, Any]) -> None:
    record["findings"].append(record["findings"][0])
    assert check(record, 66, BASE, HEAD, "scope", REVIEW)
    record["findings"].pop()
    record["findings"][0]["evidence"] = " "
    assert check(record, 66, BASE, HEAD, "scope", REVIEW)


def test_template_fails_closed() -> None:
    template = SCRIPT.parents[1] / "docs" / "engineering" / "handoffs" / "candidate.json"
    assert check(json.loads(template.read_text(encoding="utf-8")), 66, BASE, HEAD, "infra", REVIEW)


def test_new_reply_invalidates_same_commit(record: dict[str, Any]) -> None:
    record["checks"]["infra"] = receipt(record, "infra")
    for stage in ("infra", "final"):
        assert not check(record, 66, BASE, HEAD, stage, REVIEW)
        assert check(record, 66, BASE, HEAD, stage, "review-42/reply-52/overflow-none")


@pytest.mark.parametrize("key", ["revision", "pr"])
def test_boolean_is_not_an_integer_identifier(record: dict[str, Any], key: str) -> None:
    record["pr"] = 1
    record[key] = True
    assert check(record, 1, BASE, HEAD, "infra", REVIEW)


def test_command_exit_codes(
    record: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "report.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            str(SCRIPT),
            str(path),
            "--pr",
            "66",
            "--base",
            BASE,
            "--head",
            HEAD,
            "--base-branch",
            "parent",
            "--report-sha256",
            REPORT,
            "--findings",
            "F1,F2",
            "--unresolved",
            "0",
            "--stage",
            "infra",
            "--review-ref",
            REVIEW,
        ],
    )
    run = MODULE["main"]
    assert run() == 2
    for invalid in (
        '{"value": NaN}',
        '{"value": Infinity}',
        '{"value":1e900}',
        " " * (MODULE["MAX_BYTES"] + 1),
        '{"pr":66,"pr":66}',
        '{"checks":{"ci":null,"ci":null}}',
        "{",
        "[" * 5000,
    ):
        path.write_text(invalid, encoding="utf-8")
        assert run() == 2
    path.write_text("{}", encoding="utf-8")
    assert run() == 1
    path.write_text(json.dumps(record), encoding="utf-8")
    assert run() == 0
    sys.argv[sys.argv.index("infra")] = "scope"
    assert run() == 0
    for repeated in (["--pr=66"], ["--stage", "final"], ["--unresolved", "0"]):
        with monkeypatch.context() as patch:
            patch.setattr(sys, "argv", [*sys.argv, *repeated])
            with pytest.raises(SystemExit) as exc:
                run()
            assert exc.value.code == 2
    path.rename(tmp_path / "actual")
    path.symlink_to(tmp_path / "actual")
    assert run() == 2
    path.unlink()
    path.mkdir()
    assert run() == 2
    path.rmdir()
    os.mkfifo(path)
    assert run() == 2


@pytest.mark.parametrize(
    "field", ["review_ref", "base", "base_branch", "owner", "risks", "coverage", "findings", "head"]
)
def test_updating_top_level_cannot_recycle_passes(record: dict[str, Any], field: str) -> None:
    record["checks"]["infra"] = receipt(record, "infra")
    if field == "coverage":
        record[field]["resolved_replies"] = "corrected reply"
    elif field == "findings":
        record[field][0]["evidence"] = "different replay"
    elif field == "risks":
        record[field].append("changed recovery")
    elif field == "review_ref":
        record[field] += "/edits-" + "a" * 64
    elif field in ("base", "head"):
        record[field] = "c" * 40
        for row in record["findings"]:
            row["head"] = record["head"]
    else:
        record[field] = "new-owner-or-branch"
    errors = check(
        record,
        base=record["base"],
        head=record["head"],
        stage="final",
        review=record["review_ref"],
        branch=record["base_branch"],
    )
    assert len(errors) == 5
    assert all("stale" in error for error in errors)


@pytest.mark.parametrize("surface", MODULE["SURFACES"])
def test_all_review_surfaces_required(record: dict[str, Any], surface: str) -> None:
    del record["coverage"][surface]
    assert check(record, stage="scope")


def test_different_base_and_current_review_required(record: dict[str, Any]) -> None:
    assert check(record, stage="scope", branch="next")
    record["base"] = HEAD
    assert check(record, stage="scope", base=HEAD)
    record["base"] = BASE
    record["review_ref"] = "latest"
    assert check(record, stage="scope", review="latest")


@pytest.mark.parametrize("value", [True, False, None, -1, 4, "0"])
def test_unresolved_requires_explicit_zero(record: dict[str, Any], value: object) -> None:
    assert check(record, stage="scope", unresolved=1)
    record["unresolved_threads"] = value
    assert check(record, stage="scope")


@pytest.mark.parametrize("ids", ["", "F1,F2,F3", "F1", "F1,F1,F2", "none", "F1, F2"])
def test_findings_match_review(record: dict[str, Any], ids: str) -> None:
    assert check(record, stage="scope", findings=ids)
    record["findings"] = []
    assert check(record, stage="scope")
    assert not check(record, stage="scope", findings="none")


@pytest.mark.parametrize("key", ["head", "reason", "evidence"])
def test_stale_withdrawal_rejected(record: dict[str, Any], key: str) -> None:
    record["findings"][1][key] = BASE if key == "head" else " "
    assert check(record, stage="scope")


@pytest.mark.parametrize("key", ["by", "result", "evidence", "scope"])
def test_receipt_fields(record: dict[str, Any], key: str) -> None:
    record["checks"]["review"][key] = "fail" if key == "result" else ""
    assert check(record)


def test_verifier_separation_and_stack(record: dict[str, Any]) -> None:
    record["revision"] += 1
    record["checks"].pop("stack")
    assert not check(record)
    record["checks"]["infra"] = receipt(record, "infra")
    assert check(record, stage="final") == ["Missing or stale stack pass"]
    record["checks"]["stack"] = receipt(record, "stack")
    # Two-role model: the single post-push independent verifier may sign both
    # independent and infra receipts, while the publisher cannot sign either.
    record["checks"]["infra"]["by"] = " INDEPENDENT "
    assert not check(record, stage="final")
    record["checks"]["infra"]["by"] = " Builder "
    assert check(record, stage="final") == ["infra needs a verifier distinct from the publisher"]
    record["checks"]["infra"]["by"] = "infra"
    record["checks"]["independent"]["by"] = "Builder"
    assert check(record) == ["independent needs a verifier distinct from the publisher"]


@pytest.mark.parametrize(
    ("source", "target"), [("ci", "infra"), ("review", "stack"), ("ci", "independent")]
)
def test_receipts_are_not_interchangeable(record: dict[str, Any], source: str, target: str) -> None:
    record["checks"]["infra"] = receipt(record, "infra")
    assert not check(record, stage="final")
    record["checks"][target] = record["checks"][source]
    assert check(record, stage="final") == [f"Missing or stale {target} pass"]


def test_report_amendment_invalidates_scope(record: dict[str, Any]) -> None:
    amended = "d" * 64
    assert check(record, stage="scope", report=amended)
    record["report_sha256"] = amended
    assert not check(record, stage="scope", report=amended)
    assert check(record, report=amended)


@pytest.mark.parametrize("path", ["candidate", "finding", "receipt", "coverage", "checks"])
def test_unknown_fields_fail_closed(record: dict[str, Any], path: str) -> None:
    where = {
        "candidate": record,
        "finding": record["findings"][0],
        "receipt": record["checks"]["ci"],
        "coverage": record["coverage"],
        "checks": record["checks"],
    }
    where[path]["blocked"] = True
    assert check(record, stage="infra" if path == "receipt" else "scope")


@pytest.mark.parametrize("missing", ["none", " NONE "])
def test_absence_is_not_evidence(record: dict[str, Any], missing: str) -> None:
    record["coverage"]["overflow"] = "none"
    assert not check(record, stage="scope")
    record["checks"]["ci"] = receipt(record, "ci")
    record["checks"]["ci"]["evidence"] = missing
    assert "Missing or stale ci pass" in check(record)
    record["findings"][0]["evidence"] = missing
    assert check(record, stage="scope")
