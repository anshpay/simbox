"""Exercise the handoff check without Git, the forge, or a running agent."""

from __future__ import annotations

import json
import runpy
import sys
from pathlib import Path
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check-handoff.py"
MODULE = runpy.run_path(str(SCRIPT))
CHECK = MODULE["check"]
REVIEW = "review-42/reply-51/overflow-none"
HEAD = "a" * 40
BASE = "b" * 40


@pytest.fixture
def record() -> dict[str, Any]:
    return {
        "pr": 66,
        "review_ref": REVIEW,
        "base": BASE,
        "head": HEAD,
        "owner": "builder",
        "revision": 2,
        "coverage": {"inline": "t1", "body": "r1", "overflow": "c1"},
        "checks": {"ci": HEAD, "review": HEAD, "independent": HEAD},
        "risks": ["immediate reboot"],
        "findings": [
            {"id": "F1", "status": "verified", "evidence": "replay A", "head": HEAD},
            {"id": "F2", "status": "withdrawn", "evidence": "fixture replaced listing"},
        ],
    }


def test_final_requires_fresh_live_result(record: dict[str, Any]) -> None:
    assert not CHECK(record, 66, BASE, HEAD, "infra", REVIEW)
    assert CHECK(record, 66, BASE, HEAD, "final", REVIEW)
    record["checks"]["infra"] = HEAD
    assert not CHECK(record, 66, BASE, HEAD, "final", REVIEW)
    record["checks"]["infra"] = BASE
    assert CHECK(record, 66, BASE, HEAD, "final", REVIEW)


@pytest.mark.parametrize("key", ["ci", "independent", "review"])
def test_reject_stale_check(record: dict[str, Any], key: str) -> None:
    record["checks"][key] = BASE
    assert CHECK(record, 66, BASE, HEAD, "infra", REVIEW)


@pytest.mark.parametrize("status", ["confirmed", "assigned", "fixed", "unknown", "deferred"])
def test_no_unverified_findings(record: dict[str, Any], status: str) -> None:
    record["findings"][0]["status"] = status
    assert CHECK(record, 66, BASE, HEAD, "infra", REVIEW)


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
    assert CHECK(record, 66, BASE, HEAD, "infra", REVIEW)


def test_recheck_on_change(record: dict[str, Any]) -> None:
    assert CHECK(record, 65, BASE, HEAD, "infra", REVIEW)
    assert CHECK(record, 66, HEAD, HEAD, "infra", REVIEW)
    assert CHECK(record, 66, BASE, BASE, "infra", REVIEW)
    record["findings"][0]["head"] = BASE
    assert CHECK(record, 66, BASE, HEAD, "infra", REVIEW)
    record["findings"] = []
    record["coverage"]["inline"] = ""
    assert CHECK(record, 66, BASE, HEAD, "infra", REVIEW)


def test_deduplicate_and_validate_evidence(record: dict[str, Any]) -> None:
    record["findings"].append(record["findings"][0])
    assert CHECK(record, 66, BASE, HEAD, "infra", REVIEW)
    record["findings"].pop()
    record["findings"][0]["evidence"] = " "
    assert CHECK(record, 66, BASE, HEAD, "infra", REVIEW)


def test_template_fails_closed() -> None:
    template = SCRIPT.parents[1] / "docs" / "engineering" / "handoffs" / "candidate.json"
    assert CHECK(json.loads(template.read_text(encoding="utf-8")), 66, BASE, HEAD, "infra", REVIEW)


def test_new_reply_invalidates_same_commit(record: dict[str, Any]) -> None:
    record["checks"]["infra"] = HEAD
    for stage in ("infra", "final"):
        assert not CHECK(record, 66, BASE, HEAD, stage, REVIEW)
        assert CHECK(record, 66, BASE, HEAD, stage, "review-42/reply-52/overflow-none")


@pytest.mark.parametrize("key", ["revision", "pr"])
def test_boolean_is_not_an_integer_identifier(record: dict[str, Any], key: str) -> None:
    record["pr"] = 1
    record[key] = True
    assert CHECK(record, 1, BASE, HEAD, "infra", REVIEW)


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
            "--stage",
            "infra",
            "--review-ref",
            REVIEW,
        ],
    )
    run = MODULE["main"]
    assert run() == 2
    for invalid in ('{"pr":66,"pr":66}', '{"checks":{"ci":null,"ci":null}}', "{", "[" * 5000):
        path.write_text(invalid, encoding="utf-8")
        assert run() == 2
    path.write_text("{}", encoding="utf-8")
    assert run() == 1
    path.write_text(json.dumps(record), encoding="utf-8")
    assert run() == 0
