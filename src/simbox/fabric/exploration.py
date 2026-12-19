"""Small deterministic event-order exploration helpers for synthetic fixtures.

This module deliberately stays independent of drivers and services.  It gives
tests a portable way to retain the seed and exact event order that produced a
failure, then replay that order during diagnosis.
"""

from __future__ import annotations

import random
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from simbox.errors import FabricError

__all__ = [
    "OrderingFixture",
    "OrderingRun",
    "ReplayReport",
    "perturb_event_order",
    "replay_event_order",
    "shrink_failure_order",
]


@dataclass(frozen=True)
class OrderingFixture:
    """A bounded synthetic event sequence used by an exploration test."""

    events: tuple[str, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.events, tuple) or not self.events:
            raise FabricError("Ordering fixture must contain at least one event")
        if len(self.events) > 256 or any(
            not isinstance(event, str) or not event for event in self.events
        ):
            raise FabricError("Ordering fixture events must be non-empty strings (maximum 256)")
        if len(set(self.events)) != len(self.events):
            raise FabricError("Ordering fixture events must be unique")


@dataclass(frozen=True)
class OrderingRun:
    """One control or seeded run, including the exact replayable order."""

    seed: int | None
    order: tuple[str, ...]
    perturbed: bool


def perturb_event_order(fixture: OrderingFixture, seed: int | None) -> OrderingRun:
    """Return a deterministic order. ``seed=None`` is the fixed control."""

    if not isinstance(fixture, OrderingFixture):
        raise FabricError("fixture must be an OrderingFixture")
    if seed is not None and (isinstance(seed, bool) or not isinstance(seed, int)):
        raise FabricError("seed must be an integer or None")
    order = list(fixture.events)
    if seed is None:
        return OrderingRun(seed=None, order=fixture.events, perturbed=False)
    random.Random(seed).shuffle(order)  # noqa: S311 - reproducible test exploration
    return OrderingRun(seed=seed, order=tuple(order), perturbed=tuple(order) != fixture.events)


def replay_event_order(fixture: OrderingFixture, order: Sequence[str]) -> tuple[str, ...]:
    """Validate and return a recorded event order for deterministic replay."""

    if not isinstance(fixture, OrderingFixture):
        raise FabricError("fixture must be an OrderingFixture")
    replayed = tuple(order)
    if len(replayed) != len(fixture.events) or any(
        not isinstance(event, str) for event in replayed
    ):
        raise FabricError("Replay order must contain each fixture event exactly once")
    if set(replayed) != set(fixture.events):
        raise FabricError("Replay order must contain each fixture event exactly once")
    return replayed


@dataclass(frozen=True)
class ReplayReport:
    """Observed outcomes. None means pass. Retries exclude discovery and shrink probes."""

    seed: int | None
    original: tuple[str, ...]
    minimized: tuple[str, ...]
    failure_id: str | None
    retries: tuple[str | None, ...]
    uncontrolled_inputs: tuple[str, ...]
    probes: int
    budget_exhausted: bool

    @property
    def matching_failures(self) -> int:
        return 0 if self.failure_id is None else self.retries.count(self.failure_id)

    @property
    def matching_failure_rate(self) -> float:
        """Fraction of minimized retries that hit the original failure."""
        return self.matching_failures / len(self.retries)

    @property
    def failure_rate(self) -> float:
        """Fraction of retries with any failure, including new failures on a control."""
        return (len(self.retries) - self.retries.count(None)) / len(self.retries)


def shrink_failure_order(
    fixture: OrderingFixture,
    seed: int | None,
    evaluate: Callable[[tuple[str, ...]], str | None],
    *,
    retries: int = 5,
    max_probes: int = 256,
    uncontrolled_inputs: tuple[str, ...] = (),
) -> ReplayReport:
    """Greedily delete events, then independently retry the exact retained order.

    Supply a fresh synthetic state per evaluation and a stable failure ID or
    None for success. At most 1 + max_probes + retries calls are made. The
    result records observations, without guaranteeing a global minimum or
    reproducibility. Replay minimized directly, without reshuffling it.
    """
    if not callable(evaluate):
        raise FabricError("evaluate must be callable")
    for name, value, limit in (("retries", retries, 100), ("max_probes", max_probes, 1024)):
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= limit:
            raise FabricError(f"{name} must be an integer between 1 and {limit}")
    if (
        not isinstance(uncontrolled_inputs, tuple)
        or len(uncontrolled_inputs) > 256
        or any(not isinstance(item, str) or not item.strip() for item in uncontrolled_inputs)
    ):
        raise FabricError("Expected up to 256 nonblank uncontrolled input names")

    def observe(order: tuple[str, ...]) -> str | None:
        result = evaluate(order)
        if result is not None and (not isinstance(result, str) or not result.strip()):
            raise FabricError("Expected a nonblank failure ID or None")
        return result

    original = perturb_event_order(fixture, seed).order
    failure_id = observe(original)
    retained = original
    probes = index = 0
    exhausted = False
    while failure_id is not None and len(retained) > 1 and index < len(retained):
        if probes == max_probes:
            exhausted = True
            break
        candidate = retained[:index] + retained[index + 1 :]
        probes += 1
        if observe(candidate) == failure_id:
            retained = candidate
            index = 0
        else:
            index += 1

    return ReplayReport(
        seed=seed,
        original=original,
        minimized=retained,
        failure_id=failure_id,
        retries=tuple(observe(retained) for _ in range(retries)),
        uncontrolled_inputs=uncontrolled_inputs,
        probes=probes,
        budget_exhausted=exhausted,
    )
