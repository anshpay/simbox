from __future__ import annotations

import pytest

from simbox.errors import FabricError
from simbox.fabric.exploration import (
    OrderingFixture,
    perturb_event_order,
    replay_event_order,
    shrink_failure_order,
)


def test_seeded_order_is_repeatable_and_replayable() -> None:
    fixture = OrderingFixture(("write-local", "upload", "ack"))
    first = perturb_event_order(fixture, 7)
    second = perturb_event_order(fixture, 7)

    assert first == second
    assert first.perturbed is True
    assert replay_event_order(fixture, first.order) == first.order


def test_control_keeps_known_safe_order() -> None:
    fixture = OrderingFixture(("write-local", "upload", "ack"))
    control = perturb_event_order(fixture, None)

    assert control.order == fixture.events
    assert control.perturbed is False

    def fails(order: tuple[str, ...]) -> bool:
        return order.index("ack") < order.index("upload")

    assert fails(control.order) is False
    assert fails(perturb_event_order(fixture, 7).order) is True


def test_replay_rejects_missing_or_unknown_events() -> None:
    fixture = OrderingFixture(("a", "b"))
    with pytest.raises(FabricError):
        replay_event_order(fixture, ("a", "a"))
    with pytest.raises(FabricError):
        replay_event_order(fixture, ("a", "b", "c"))


def test_shrink_preserves_regression_and_seed() -> None:
    fixture = OrderingFixture(("write-local", "upload", "ack"))

    def evaluate(order: tuple[str, ...]) -> str | None:
        if "upload" not in order or "ack" not in order:
            return "missing-event"
        return "early-ack" if order.index("ack") < order.index("upload") else None

    report = shrink_failure_order(fixture, 7, evaluate)
    assert report == shrink_failure_order(fixture, 7, evaluate)
    assert report.seed == 7
    assert report.original == ("ack", "write-local", "upload")
    assert report.minimized == ("ack", "upload")
    assert evaluate(report.minimized) == report.failure_id == "early-ack"
    assert report.matching_failures == len(report.retries) == 5
    assert report.matching_failure_rate == report.failure_rate == 1
    assert not report.budget_exhausted

    control = shrink_failure_order(fixture, None, evaluate)
    assert control.original == control.minimized == fixture.events
    assert control.failure_id is None and control.probes == 0
    assert control.failure_rate == control.matching_failure_rate == 0


def test_retries_distinguish_flaky_and_unrelated_failures() -> None:
    outcomes = iter(["early-ack", None, "different", "early-ack"])
    report = shrink_failure_order(
        OrderingFixture(("ack",)),
        1,
        lambda _: next(outcomes),
        retries=3,
        uncontrolled_inputs=("clock",),
    )
    assert report.uncontrolled_inputs == ("clock",)
    assert report.retries == (None, "different", "early-ack")
    assert report.matching_failures == 1
    assert report.matching_failure_rate == 1 / 3
    assert report.failure_rate == 2 / 3


def test_budget_stops_search_and_reserves_exact_retries() -> None:
    calls: list[tuple[str, ...]] = []

    def evaluate(order: tuple[str, ...]) -> str:
        calls.append(order)
        return "failure"

    fixture = OrderingFixture(("a", "b", "c"))
    report = shrink_failure_order(fixture, None, evaluate, max_probes=1, retries=2)
    assert report.budget_exhausted and report.probes == 1
    assert calls == [fixture.events, ("b", "c"), ("b", "c"), ("b", "c")]


@pytest.mark.parametrize("value", [True, 0, -1, 1025, 1.5])
def test_invalid_limits_rejected_before_evaluation(value: int) -> None:
    fixture = OrderingFixture(("event",))
    with pytest.raises(FabricError, match="retries"):
        shrink_failure_order(
            fixture, None, lambda _: pytest.fail("unexpected evaluation"), retries=value
        )
    with pytest.raises(FabricError, match="max_probes"):
        shrink_failure_order(
            fixture, None, lambda _: pytest.fail("unexpected evaluation"), max_probes=value
        )


def test_invalid_evidence_rejected() -> None:
    fixture = OrderingFixture(("event",))
    with pytest.raises(FabricError, match="failure ID"):
        shrink_failure_order(fixture, None, lambda _: " ")
    with pytest.raises(FabricError, match="uncontrolled"):
        shrink_failure_order(fixture, None, lambda _: None, uncontrolled_inputs=("",))
