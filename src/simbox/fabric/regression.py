"""Bounded regression search over a caller-ordered synthetic history."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class Probe:
    revision: str
    build_sha256: str
    checkpoint_sha256: str
    assertion_sha256: str


@dataclass(frozen=True)
class Observation:
    inputs: Probe
    outcome: Literal["pass", "fail", "unavailable"]


@dataclass(frozen=True)
class SearchResult:
    status: Literal["exact", "range", "inconclusive"]
    reason: str
    last_pass: str | None
    first_fail: str | None
    observations: tuple[Observation, ...]
    uncertain: tuple[str, ...]


def bisect_regression(
    history: tuple[tuple[str, str | None], ...],
    *,
    checkpoint_sha256: str,
    assertion_sha256: str,
    run: Callable[[Probe], Observation],
) -> SearchResult:
    """Accept oldest-first (full Git ID, verified build SHA-256 or None) pairs.

    The caller supplies a trusted, bounded synthetic runner, restoring the
    checkpoint for each call. Reuse the same build pin for both attempts.
    At most 512 calls. Exactness applies only to this supplied history.
    """
    if not isinstance(history, tuple) or not 2 <= len(history) <= 256:
        raise ValueError("expected 2 to 256 ordered revisions")

    def digest(value: str) -> bool:
        return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None

    if not digest(checkpoint_sha256) or not digest(assertion_sha256):
        raise ValueError("checkpoint and assertion require SHA-256 pins")
    revisions: list[str] = []
    probes: list[Probe | None] = []
    for revision, build in history:
        if (
            not isinstance(revision, str)
            or not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", revision)
            or revision in revisions
            or (build is not None and not digest(build))
        ):
            raise ValueError("expected unique full revisions and pinned builds")
        revisions.append(revision)
        probes.append(
            Probe(revision, build, checkpoint_sha256, assertion_sha256)
            if build is not None
            else None
        )

    evidence: list[Observation] = []
    uncertain: list[str] = []
    results: dict[int, str] = {}

    def report(reason: str, left: int | None = None, right: int | None = None) -> SearchResult:
        status: Literal["exact", "range", "inconclusive"] = "inconclusive"
        if left is not None and right is not None:
            status = "range" if uncertain else "exact"
        return SearchResult(
            status,
            reason,
            revisions[left] if left is not None else None,
            revisions[right] if right is not None else None,
            tuple(evidence),
            tuple(uncertain),
        )

    # Locate a candidate boundary first, then audit skipped revisions.
    # Binary search alone cannot detect a transient earlier failure.
    def search_order() -> Iterator[int]:
        low, high = 0, len(history) - 1
        yield low
        yield high
        while high - low > 1:
            middle = (low + high) // 2
            yield middle
            if results[middle] == "pass":
                low = middle
            else:
                high = middle
        yield from (i for i in range(len(history)) if i not in results)

    for index in search_order():
        probe = probes[index]
        outcome = "unknown"
        if probe is not None:
            for _ in range(2):
                observed = run(probe)
                evidence.append(observed)
                if observed.inputs != probe:
                    return report("inputs changed")
                if observed.outcome not in ("pass", "fail", "unavailable"):
                    return report("invalid outcome")
            first, second = evidence[-2:]
            if first.outcome == second.outcome and first.outcome != "unavailable":
                outcome = first.outcome
        results[index] = outcome
        if outcome == "unknown":
            uncertain.append(revisions[index])

    passes = [i for i, value in results.items() if value == "pass"]
    failures = [i for i, value in results.items() if value == "fail"]
    if not passes or not failures:
        return report("missing passing or failing control")
    if max(passes) > min(failures):
        return report("failure followed by a pass")
    if results[0] != "pass":
        return report("unverified baseline")
    if uncertain:
        # Include even an early gap that might hide a transient failure.
        first_gap = min(i for i, value in results.items() if value == "unknown")
        left = min(first_gap, min(failures)) - 1
        return report("missing or conflicting observations", left, min(failures))
    return report("confirmed transition", max(passes), min(failures))
